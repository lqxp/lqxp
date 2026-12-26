//! The `qxp.2` client, shared by native clients and the web worker
//! (WebAssembly). Only the [`transport::Platform`] differs per platform.
//!
//! Planes: the Guichet (account, tokens) over a
//! short-lived Noise connection; the Poste request connection (deposits,
//! objects) over Noise; the Poste feed (public, verified by signed
//! checkpoints). Never two planes on one connection.

pub mod account;
pub mod backup;
pub mod call_log;
pub mod calls;
pub mod call_prefs;
mod backlog;
mod badges;
#[cfg(any(test, feature = "bench"))]
#[doc(hidden)]
pub mod bench;
pub mod channel;
mod changes;
pub mod chat_flags;
pub mod emoji_prefs;
pub mod config;
pub mod contacts;
mod conversation;
mod deposit;
mod devices;
mod direct;
mod epochs;
pub mod expiry;
mod features;
mod files;
mod groupfeed;
mod group_changes;
mod group_info;
mod group_invites;
mod group_trust;
pub mod groups;
pub mod ker;
mod household;
mod latest;
mod inbox;
mod inclusion;
mod notify;
mod invite;
pub mod media;
mod kt;
mod local_delete;
mod message_info;
pub mod parcel;
pub mod household_feed;
pub mod household_history;
pub mod household_groups;
#[cfg(test)]
mod page_safety;
mod pairing;
pub mod message_store;
mod poste;
#[cfg(test)]
mod profile_limits_tests;
mod profile;
#[doc(hidden)]
pub use profile::file_copies;
mod receipts;
pub mod reports;
mod resend;
pub mod search;
pub mod shared_media;
mod settings;
mod silent;
pub mod feedconn;
pub mod forward;
pub mod maintenance;
pub mod personas;
pub mod polls;
pub mod messaging;
pub mod recovery;
pub mod rejoin;
mod saved;
pub mod rpc;
pub mod state;
pub mod studio;
pub mod transport;
pub mod typing;

use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine as _;
use zeroize::Zeroize;
use serde::{Deserialize, Serialize};

use crate::feed::{FeedState, FeedVerifier};
use crate::kdf::SecretBuf;
use crate::label::{SlotParams, SlotSettings, PROVISIONAL_SLOT_SETTINGS};
use crate::mls::{Device, Provider};
use crate::noise::StaticPublic;
use crate::sig::MlDsa65Public;
use crate::translog::WitnessPolicy;
use crate::{CoreError, Result};

pub use crate::model::PrivacyProfile;
pub use state::{ClientEvent, ClientState, Contact, MessageStatus};
pub use transport::{day_of, Platform, Socket};
pub use group_invites::decode_group_link;

/// Configuration of a client (from the runtime configuration of the web
/// app, or compiled into native clients). Keys are pinned here.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfig {
    pub guichet_url: String,
    pub poste_rpc_url: String,
    pub poste_feed_url: String,
    pub vitrine_url: String,
    /// Base64 `x25519 ‖ ml-kem-768` static keys of the request planes.
    pub guichet_static: String,
    pub poste_static: String,
    /// Base64 ML-DSA-65 key of the feed checkpoints.
    pub checkpoint_key: String,
    /// Base64 SLH-DSA key of the transparency log heads.
    pub log_key: String,
    /// Public names bound into Privacy Pass challenges.
    pub issuer: String,
    pub origin: String,
    pub feed_id: u32,
    /// Prefix of invitation links (`…#invite=`).
    pub invite_base: String,
    /// Random delay before automatic reactions to the feed.
    #[serde(default = "default_reaction")]
    pub reaction_delay_ms: (u64, u64),
    /// Tokens per issuance request (at most 32); refills come in whole
    /// batches.
    #[serde(default = "default_batch")]
    pub token_batch: u32,
    /// A refill is scheduled when fewer tokens than this are held for a
    /// context (default: half a batch).
    #[serde(default)]
    pub token_reserve: Option<u32>,
    /// Deposits a burst may spend without waiting for a refill: the deposit
    /// reserve never falls below this between refills unless a burst
    /// spends it, so a send never waits for the Guichet while the wallet is
    /// not empty.
    #[serde(default = "default_deposit_burst")]
    pub deposit_burst: u32,
    /// Random delay before a background refill: the Guichet
    /// never sees a refill right before an anonymous operation, and the
    /// refill does not follow the deposits that made it necessary
    /// (`tests/token_reserve.rs` measures how much it does).
    #[serde(default = "default_refill_delay")]
    pub refill_delay_ms: (u64, u64),
    /// Random delay before queued deposits are sent after a refill.
    #[serde(default = "default_flush_delay")]
    pub flush_delay_ms: (u64, u64),
    /// Random delay before gossip heads are checked with a proof.
    #[serde(default = "default_proof_delay")]
    pub proof_delay_ms: (u64, u64),
    /// Random delay between "send" and the deposit of a message (VEL
    /// send-time shaping): the deposit time no longer
    /// mirrors the keystroke. `None`: the privacy profile's default.
    #[serde(default)]
    pub send_delay_ms: Option<(u64, u64)>,
    /// Random delay between a profile change and its message to each
    /// contact, drawn for each contact on its own.
    #[serde(default = "default_profile_delay")]
    pub profile_delay_ms: (u64, u64),
    /// Random wait before the first chunk of a history transfer to a new
    /// household device. `None`: up to ten minutes.
    #[serde(default)]
    pub history_delay_ms: Option<(u64, u64)>,
    /// Random wait before the device of the account adds a new household
    /// device to each 1:1 and each group, drawn for each. `None`: up to six hours
    /// (`household::enrol::ADD_JITTER_MS`).
    #[serde(default)]
    pub household_add_delay_ms: Option<(u64, u64)>,
    /// Test knob: fixed range of delays from one rotation of the session
    /// to the next, drawn for each. `None`: a time drawn between a
    /// quarter and a half of the session's remaining lifetime, at least
    /// four weeks before its expiry when possible.
    #[serde(default)]
    pub household_session_rotate_ms: Option<(u64, u64)>,
    /// Least wait before the device of the account seals the catch-up of a
    /// 1:1 it added a household device to: a contact that writes before it
    /// read the add writes in the epoch before, which the new device cannot
    /// read. `None`: one minute.
    #[serde(default)]
    pub household_catch_up_floor_ms: Option<u64>,
    /// Wait before a receipt leaves on its own (one carried by our next
    /// message never waits): uniform in this range for tests. `None`: 20 s
    /// plus an exponential wait of mean 2 min, at most 10 min.
    #[serde(default)]
    pub receipt_delay_ms: Option<(u64, u64)>,
    /// Whether the Poste can tie our deposits to our feed connection: a
    /// browser (by its IP), or the app with Tor off. Set by the platform
    /// ([`Client::set_deposits_linked`]); true when absent. Then a receipt never leaves alone: a deposit of
    /// ours into the conversation would single us out among the watchers
    /// of its bucket. It rides on our next message there, or is dropped
    /// after 7 days.
    #[serde(default = "linked_by_default")]
    pub deposits_linked: bool,
    /// Witness public keys (base64 ML-DSA-65) and how many of them must
    /// have cosigned a log head or a feed checkpoint before it is trusted;
    /// 0 trusts both on the operator's signature alone.
    #[serde(default)]
    pub witnesses: Vec<String>,
    #[serde(default)]
    pub witness_threshold: u32,
    /// Reuse of the Poste request connection: how much one
    /// connection links for the Poste. The user's profile
    /// ([`crate::model::Settings`]) can only make it stricter.
    #[serde(default)]
    pub privacy_profile: PrivacyProfile,
    /// Time after which a counter skipped in a conversation and still
    /// missing raises an alarm (an item withheld from this client).
    #[serde(default = "default_gap_alarm")]
    pub gap_alarm_ms: u64,
    /// Slot and bucket parameters of the feed labels, checked by
    /// [`crate::label::SlotParams::new`]; the defaults are provisional
    /// until the load test sets them.
    #[serde(default = "default_slot_ms")]
    pub slot_ms: u64,
    #[serde(default = "default_rotation_window")]
    pub rotation_window_ms: u64,
    #[serde(default = "default_bucket_bits")]
    pub bucket_bits_small: u8,
    #[serde(default = "default_bucket_bits_large_extra")]
    pub bucket_bits_large_extra: u8,
    #[serde(default = "default_large_class_devices")]
    pub large_class_devices: u32,
    /// First slot of `bucket_bits_small`; earlier slots keep
    /// `previous_bucket_bits_small`.
    #[serde(default)]
    pub bucket_bits_since_slot: u64,
    #[serde(default = "default_bucket_bits")]
    pub previous_bucket_bits_small: u8,
    /// How long the head known from deposits and the request channel may
    /// stay ahead of the feed connection before the connection is asked
    /// for a checkpoint to show it still serves.
    #[serde(default = "default_feed_stall")]
    pub feed_stall_ms: u64,
    /// Join requests accepted within this time go in one commit.
    #[serde(default = "default_join_batch")]
    pub join_batch_ms: u64,
    /// Period of the feed's anchor checkpoints (the Poste's
    /// `checkpoint_push_ms`): one signed at a multiple of it is an anchor.
    #[serde(default = "default_anchor_ms")]
    pub anchor_ms: u64,
    /// Period of the anchors the witnesses cosign, a multiple of
    /// `anchor_ms`: a checkpoint signed later than one period after the
    /// last cosigned anchor is not trusted before the next one is. At most
    /// [`max_witness_anchor_ms`] of the threshold, its value when absent.
    #[serde(default)]
    pub witness_anchor_ms: Option<u64>,
    /// Final checkpoints asked after every feed rotation: those of the
    /// last this many epochs (1 to 16), whether the client was away or
    /// not, so the request tells nothing of when it was last online.
    #[serde(default = "default_feed_epoch_window")]
    pub feed_epoch_window: u8,
    /// Overrides of the profile: operations and age per connection.
    #[serde(default)]
    pub poste_max_uses: Option<u32>,
    #[serde(default)]
    pub poste_max_age_ms: Option<u64>,
    /// Lowest web release version allowed to run this client;
    /// from the signed configuration.
    #[serde(default)]
    pub min_web_version: Option<String>,
    /// The default public channel every account reads, when the server
    /// has one.
    #[serde(default)]
    pub channel: Option<ChannelConfig>,
    /// Where user-created channels are read, when the server
    /// allows them.
    #[serde(default)]
    pub user_channels: Option<UserChannelsConfig>,
}

/// User-created channels: one Poste, many logs, each named by the hash of
/// its root key. Their heads are signed with `checkpointKey` under
/// `feedId` and cosigned by `witnesses`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserChannelsConfig {
    pub feed_id: u32,
    /// HTTP(S) URL of a log's root key (`?channel=HEX` is appended).
    pub root_url: String,
    /// HTTP(S) URL of a head's cosignatures (`?size=N&channel=HEX`).
    pub cosignatures_url: String,
    /// Distinct cosignatures from `witnesses` a head needs.
    #[serde(default = "default_channel_threshold")]
    pub witness_threshold: u32,
}

/// Where the default public channel is read and which keys it is checked
/// with. Its heads are signed with `checkpointKey` and cosigned by
/// `witnesses`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChannelConfig {
    /// Base64 SLH-DSA-SHA2-128s public key of the channel root.
    pub root: String,
    /// `feed_id` of the channel log on the feed endpoint (not `feedId`).
    pub feed_id: u32,
    /// HTTP(S) URL that lists the cosignatures of a channel head
    /// (`?size=N` is appended).
    pub cosignatures_url: String,
    /// Distinct cosignatures from `witnesses` a channel head needs.
    #[serde(default = "default_channel_threshold")]
    pub witness_threshold: u32,
}

fn default_channel_threshold() -> u32 {
    1
}

/// Longest period of the cosigned anchors for a witness threshold: two
/// hours per witness required, so that the cosignatures cost the same at
/// any threshold, half a 4 608-byte message an hour.
#[must_use]
pub fn max_witness_anchor_ms(threshold: u32) -> u64 {
    2 * 3_600_000 * u64::from(threshold.max(1))
}

fn default_anchor_ms() -> u64 {
    crate::feed::DEFAULT_ANCHOR_MS
}

fn linked_by_default() -> bool {
    true
}

fn default_slot_ms() -> u64 {
    PROVISIONAL_SLOT_SETTINGS.slot_ms
}

fn default_rotation_window() -> u64 {
    PROVISIONAL_SLOT_SETTINGS.rotation_window_ms
}

fn default_bucket_bits() -> u8 {
    PROVISIONAL_SLOT_SETTINGS.bucket_bits_small
}

fn default_bucket_bits_large_extra() -> u8 {
    PROVISIONAL_SLOT_SETTINGS.bucket_bits_large_extra
}

fn default_large_class_devices() -> u32 {
    PROVISIONAL_SLOT_SETTINGS.large_class_devices
}

fn default_gap_alarm() -> u64 {
    10 * 60_000
}

fn default_feed_epoch_window() -> u8 {
    4
}

fn default_feed_stall() -> u64 {
    60_000
}

fn default_join_batch() -> u64 {
    30_000
}

fn default_reaction() -> (u64, u64) {
    (500, 3_000)
}

fn default_batch() -> u32 {
    32
}

fn default_deposit_burst() -> u32 {
    DEFAULT_DEPOSIT_BURST
}

/// Default of [`ClientConfig::deposit_burst`]: the 200-message burst of the
/// load test plan.
pub const DEFAULT_DEPOSIT_BURST: u32 = 200;

fn default_refill_delay() -> (u64, u64) {
    (5 * 60_000, 60 * 60_000)
}

fn default_flush_delay() -> (u64, u64) {
    (30_000, 3 * 60_000)
}

fn default_profile_delay() -> (u64, u64) {
    (0, 30 * 60_000)
}

fn default_proof_delay() -> (u64, u64) {
    (10_000, 5 * 60_000)
}

impl ClientConfig {
    /// Operations and age limits of one Poste request connection.
    #[must_use]
    pub fn poste_reuse(&self) -> (u32, u64) {
        self.poste_reuse_under(self.privacy_profile)
    }

    /// [`Self::poste_reuse`] under `profile` (overrides still apply).
    #[must_use]
    pub fn poste_reuse_under(&self, profile: PrivacyProfile) -> (u32, u64) {
        let (uses, age) = match profile {
            PrivacyProfile::Standard => (messaging::POSTE_MAX_USES, messaging::POSTE_MAX_AGE_MS),
            PrivacyProfile::Maximum => (1, messaging::POSTE_MAX_AGE_MS),
        };
        (
            self.poste_max_uses.unwrap_or(uses).clamp(1, messaging::POSTE_MAX_USES),
            self.poste_max_age_ms.unwrap_or(age).min(messaging::POSTE_MAX_AGE_MS),
        )
    }

    /// Send-time shaping delay range: the override, else the profile's
    /// (Standard 0.5-3 s, Maximum 2-20 s).
    #[must_use]
    pub fn send_delay(&self) -> (u64, u64) {
        self.send_delay_under(self.privacy_profile)
    }

    /// [`Self::send_delay`] under `profile`.
    #[must_use]
    pub fn send_delay_under(&self, profile: PrivacyProfile) -> (u64, u64) {
        self.send_delay_ms.unwrap_or(match profile {
            PrivacyProfile::Standard => (500, 3_000),
            PrivacyProfile::Maximum => (2_000, 20_000),
        })
    }

    /// The slot and bucket parameters, checked.
    ///
    /// # Errors
    /// `Config(Invalid)` when one is out of range.
    pub fn slot_params(&self) -> Result<SlotParams> {
        SlotParams::new(SlotSettings {
            slot_ms: self.slot_ms,
            rotation_window_ms: self.rotation_window_ms,
            bucket_bits_small: self.bucket_bits_small,
            bucket_bits_large_extra: self.bucket_bits_large_extra,
            large_class_devices: self.large_class_devices,
            bucket_bits_since_slot: self.bucket_bits_since_slot,
            previous_bucket_bits_small: self.previous_bucket_bits_small,
        })
        .map_err(|_| CoreError::Config(crate::signedconfig::ConfigFault::Invalid))
    }

    pub(crate) fn batch(&self) -> usize {
        (self.token_batch as usize).clamp(1, account::MAX_TOKENS_PER_REQUEST)
    }

    /// Fewer tokens of `context` than this schedule a refill. For deposits,
    /// at least [`ClientConfig::deposit_burst`] rounded up to whole batches.
    #[must_use]
    pub fn low_water(&self, context: crate::tokens::Context) -> usize {
        let reserve = self.token_reserve.map_or(self.batch() / 2, |r| r as usize);
        match context {
            crate::tokens::Context::Deposit => {
                let burst = (self.deposit_burst as usize).next_multiple_of(self.batch());
                reserve.max(burst).min(account::MAX_TOKENS_PER_DAY - self.batch())
            }
            // Asked for once a day, never by need.
            _ if context.per_device_day().is_some() => 0,
            _ => reserve,
        }
    }

    /// Tokens to request when `held` are valid: whole batches up to one
    /// batch above the low water mark, so the next refill is not due at
    /// the next spend. 0 at or above that. The same number whatever is
    /// held for a context with a fixed request
    /// ([`Context::per_device_day`](crate::tokens::Context::per_device_day)).
    #[must_use]
    pub fn refill_count(&self, context: crate::tokens::Context, held: usize) -> usize {
        if let Some(n) = context.per_device_day() {
            return n as usize;
        }
        let target = self.low_water(context) + self.batch();
        target.saturating_sub(held).next_multiple_of(self.batch())
    }
}

pub(crate) struct Keys {
    pub guichet: StaticPublic,
    pub poste: StaticPublic,
    pub checkpoint: MlDsa65Public,
    pub log: Vec<u8>,
    pub witnesses: WitnessPolicy,
    pub channel: Option<crate::channel::ChannelTrust>,
}

fn b64(s: &str) -> Result<Vec<u8>> {
    B64.decode(s.trim()).map_err(|_| CoreError::Invalid)
}

impl ClientConfig {
    /// The keys of the configuration. Whatever is wrong in it is the
    /// configuration's fault, never the account's.
    pub(crate) fn keys(&self) -> Result<Keys> {
        self.read_keys().map_err(|e| match e {
            CoreError::Config(_) => e,
            _ => CoreError::Config(crate::signedconfig::ConfigFault::Invalid),
        })
    }

    fn read_keys(&self) -> Result<Keys> {
        self.slot_params()?;
        // Without a witness the operator alone vouches for every log head
        // and checkpoint: at least the server's own witness is required.
        if self.witness_threshold == 0 {
            return Err(CoreError::Config(crate::signedconfig::ConfigFault::Invalid));
        }
        // A single witness is the server's own, listed when no
        // independent witness is configured.
        let n = self.witnesses.len();
        let thresholds = std::iter::once(self.witness_threshold).chain(self.channel.as_ref().map(|c| c.witness_threshold));
        if n > 1 && thresholds.into_iter().any(|t| !crate::translog::quorums_survive_one_liar(n, t as usize)) {
            return Err(CoreError::Invalid);
        }
        let witness_anchor_ms = self.witness_anchor_ms();
        if witness_anchor_ms == 0 || !witness_anchor_ms.is_multiple_of(self.anchor_ms) || witness_anchor_ms > max_witness_anchor_ms(self.witness_threshold) {
            return Err(CoreError::Config(crate::signedconfig::ConfigFault::Invalid));
        }
        let checkpoint = MlDsa65Public::from_bytes(&b64(&self.checkpoint_key)?)?;
        let channel = match &self.channel {
            Some(c) => Some(self.channel_trust(c, &checkpoint)?),
            None => None,
        };
        Ok(Keys {
            guichet: StaticPublic::from_bytes(&b64(&self.guichet_static)?)?,
            poste: StaticPublic::from_bytes(&b64(&self.poste_static)?)?,
            checkpoint,
            log: b64(&self.log_key)?,
            witnesses: WitnessPolicy::new(&self.witnesses, self.witness_threshold)?,
            channel,
        })
    }

    fn channel_trust(&self, channel: &ChannelConfig, checkpoint: &MlDsa65Public) -> Result<crate::channel::ChannelTrust> {
        let root = b64(&channel.root)?.try_into().map_err(|_| CoreError::Invalid)?;
        let url = channel.cosignatures_url.as_str();
        if channel.feed_id == self.feed_id || !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(CoreError::Invalid);
        }
        let witnesses =
            self.witnesses.iter().map(|w| MlDsa65Public::from_bytes(&b64(w)?)).collect::<Result<Vec<_>>>()?;
        let trust = crate::channel::ChannelTrust {
            root,
            checkpoint_key: checkpoint.clone(),
            witnesses,
            threshold: usize::try_from(channel.witness_threshold).map_err(|_| CoreError::Invalid)?,
        };
        // Refuses a threshold of 0 or above the witnesses.
        crate::channel::ChannelVerifier::new(trust.clone())?;
        Ok(trust)
    }

    /// Period of the cosigned anchors: the configured one, or the longest
    /// the threshold allows.
    #[must_use]
    pub fn witness_anchor_ms(&self) -> u64 {
        self.witness_anchor_ms.unwrap_or_else(|| max_witness_anchor_ms(self.witness_threshold))
    }

    /// Checks every key and value a client would refuse at start.
    ///
    /// # Errors
    /// `Config` for a malformed key, URL or threshold.
    pub fn validate(&self) -> Result<()> {
        self.keys().map(drop)
    }
}

/// Serialized form of everything persisted.
#[derive(Serialize, Deserialize)]
struct Persisted {
    state: ClientState,
    mls: Vec<u8>,
}

/// [`Persisted`] borrowed from the client, encoded alike: exporting the
/// state copies none of its secrets.
#[derive(Serialize)]
struct PersistedRef<'a> {
    state: &'a ClientState,
    mls: &'a [u8],
}

/// First bytes of a state blob.
pub const STATE_MAGIC: &[u8; 4] = b"QXPS";
/// Version of the state blobs [`Client::export_state`] writes and reads.
pub const STATE_BLOB_VERSION: u16 = 1;

/// Encodes a state blob:
/// `"QXPS" ‖ u16 version ‖ u32 n ‖ postcard(Persisted) (n bytes) ‖
/// u32 m ‖ postcard(GroupSection) (m bytes) ‖ JSON(StateExt)`.
/// Fields added later go into [`state::StateExt`] (`#[serde(default)]`):
/// the postcard parts, whose layout cannot change, stay readable. Messages
/// are not in it ([`message_store`]).
///
/// The blob is written in place into one allocation of the exact size:
/// no copy of the secrets is left behind by a growing buffer.
fn encode_state(state: &ClientState, mls: &[u8], groups: &groups::GroupSection) -> Result<Vec<u8>> {
    let persisted = PersistedRef { state, mls };
    let body_len = postcard::serialize_with_flavor(&persisted, postcard::ser_flavors::Size::default()).map_err(|_| CoreError::Serialization)?;
    let section_len = postcard::serialize_with_flavor(groups, postcard::ser_flavors::Size::default()).map_err(|_| CoreError::Serialization)?;
    let mut ext_len = ByteCount(0);
    serde_json::to_writer(&mut ext_len, &state.ext).map_err(|_| CoreError::Serialization)?;
    let total = 14 + body_len + section_len + ext_len.0;
    let mut out = SecretBuf::with_capacity(total);
    out.extend_from_slice(STATE_MAGIC);
    out.extend_from_slice(&STATE_BLOB_VERSION.to_be_bytes());
    out.extend_from_slice(&u32::try_from(body_len).map_err(|_| CoreError::TooLarge)?.to_be_bytes());
    let mut out = postcard::to_extend(&persisted, out).map_err(|_| CoreError::Serialization)?;
    out.extend_from_slice(&u32::try_from(section_len).map_err(|_| CoreError::TooLarge)?.to_be_bytes());
    let mut out = postcard::to_extend(groups, out).map_err(|_| CoreError::Serialization)?;
    serde_json::to_writer(&mut out, &state.ext).map_err(|_| CoreError::Serialization)?;
    if out.len() != total {
        return Err(CoreError::Serialization);
    }
    Ok(out.into_vec())
}

/// An `io::Write` that only counts.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The MLS storage of a decoded blob; the encoded copy is wiped.
fn open_mls(persisted: &mut Persisted) -> Result<Provider> {
    let provider = Provider::from_bytes(&persisted.mls);
    persisted.mls.zeroize();
    provider
}

/// Splits `u32 n ‖ n bytes ‖ rest`.
fn take_sized(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_at_checked(4).ok_or(CoreError::Serialization)?;
    let len = usize::try_from(u32::from_be_bytes([len[0], len[1], len[2], len[3]])).map_err(|_| CoreError::Serialization)?;
    rest.split_at_checked(len).ok_or(CoreError::Serialization)
}

/// Splits a state blob into the client state and its MLS storage, as
/// whoever copies the blob can. Server builds only: tests play an
/// attacker holding a stolen state.
#[cfg(feature = "server")]
pub fn open_state_blob(bytes: &[u8]) -> Result<(ClientState, Provider)> {
    let mut d = decode_state(bytes)?;
    let provider = open_mls(&mut d.persisted)?;
    Ok((d.persisted.state, provider))
}

/// A decoded state blob.
struct Decoded {
    persisted: Persisted,
    section: groups::GroupSection,
}

/// Decodes a state blob ([`encode_state`]), whole or not at all.
fn decode_state(bytes: &[u8]) -> Result<Decoded> {
    let rest = bytes.strip_prefix(STATE_MAGIC).ok_or(CoreError::Serialization)?;
    let (version, rest) = rest.split_at_checked(2).ok_or(CoreError::Serialization)?;
    match u16::from_be_bytes([version[0], version[1]]) {
        STATE_BLOB_VERSION => {}
        newer if newer > STATE_BLOB_VERSION => return Err(CoreError::Unsupported),
        _ => return Err(CoreError::State("unsupported state format")),
    }
    let (body, rest) = take_sized(rest)?;
    let (groups, ext) = take_sized(rest)?;
    let (section, trailing): (groups::GroupSection, &[u8]) =
        postcard::take_from_bytes(groups).map_err(|_| CoreError::Serialization)?;
    if !trailing.is_empty() || ext.is_empty() {
        return Err(CoreError::Serialization);
    }
    let (mut persisted, trailing): (Persisted, &[u8]) =
        postcard::take_from_bytes(body).map_err(|_| CoreError::Serialization)?;
    if !trailing.is_empty() || persisted.state.format != state::STATE_FORMAT {
        return Err(CoreError::Serialization);
    }
    ker::check_versions(ext)?;
    persisted.state.ext = serde_json::from_slice(ext).map_err(|_| CoreError::Serialization)?;
    Ok(Decoded { persisted, section })
}

/// Whose items a watch entry carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Recipient {
    InviteReply { secret: [u8; 32] },
    Group { group_id: Vec<u8>, epoch: u64 },
    /// A group conversation held by this client ([`crate::group`]).
    HeldGroup { conversation: crate::model::ConversationId, epoch: u64 },
    /// Keys given by [`Client::watch_group_keys`] (the `index`-th).
    GroupEngine { index: usize },
    /// Join requests to one of our group invites, or the reply to one of
    /// our pending joins (the `index`-th of [`Client::invite_keys`]).
    GroupInvite { conversation: crate::model::ConversationId, index: usize },
    /// Parcel keys given by [`Client::watch_parcels`] (the `index`-th).
    Parcel { index: usize },
    /// Restore requests of our 1:1s, or the answer to one of ours
    /// ([`rejoin`]; the `index`-th of [`Client::restore_keys`]).
    Restore { index: usize },
}

/// The watch entries of a range of slots, with the recipients behind each.
pub(crate) struct EntryMap {
    pub slots: std::ops::RangeInclusive<u64>,
    pub entries: HashMap<qxp_wire::body::WatchEntry, Vec<Recipient>>,
    /// Wanted entries left out to stay within one connection's limit.
    pub left_out: usize,
}

/// The client.
pub struct Client {
    pub(crate) config: ClientConfig,
    pub(crate) keys: Keys,
    pub(crate) slots: SlotParams,
    /// Server time minus local time at the last `WELCOME` (memory only).
    pub(crate) clock_offset_ms: std::cell::Cell<i64>,
    /// Checkpoint signing interval of the Poste, from its `WELCOME`.
    pub(crate) checkpoint_interval_ms: std::cell::Cell<u64>,
    pub(crate) platform: Box<dyn Platform>,
    pub(crate) provider: Provider,
    pub(crate) device: Option<Device>,
    /// Per-conversation personas by contact key.
    pub(crate) personas: HashMap<[u8; 32], Device>,
    /// Our leaves in 1:1s joined as a household device, by contact id.
    pub(crate) leaves: HashMap<String, crate::household::group::DeviceLeaf>,
    /// The enrolment of this device into the household's conversations,
    /// between its key request and the Welcomes (kept in the state as
    /// `StateExt::enrolment`).
    pub(crate) enrollee: Option<crate::household::enrol::Enrollee>,
    /// Restore request labels watched today, by contact id.
    pub(crate) restore_drops: Vec<(crate::label::EpochKeys, String)>,
    /// A pairing of a new device under way (memory only: it lasts minutes).
    pub(crate) pairing: Option<Box<pairing::Pairing>>,
    /// Pairings started recently on this device (at most three in ten
    /// minutes).
    pub(crate) pair_attempts: crate::household::pairing::Attempts,
    /// Restore requests whose key is not in the map yet.
    pub(crate) restore_waiting: Vec<rejoin::WaitingRestore>,
    pub(crate) state: ClientState,
    pub(crate) messages: message_store::MessageStore,
    pub(crate) verifier: FeedVerifier,
    pub(crate) events: Vec<QueuedEvent>,
    pub(crate) poste: Option<(rpc::Rpc, u32, u64, u64)>,
    /// Entries of the slot ranges the feed connections serve (memory
    /// only), dropped when an epoch or an invitation changes.
    pub(crate) entry_maps: Vec<EntryMap>,
    pub(crate) dirty: bool,
    /// Last processing problem (static text, for diagnostics).
    pub(crate) last_error: Option<String>,
    pub(crate) login_refill_failures: u64,
    /// Log syncs repeated while an entry waited for its cosignatures.
    pub(crate) witness_waits: u64,
    /// When the log view was last synced (0: not since start).
    pub(crate) log_synced_ms: u64,
    /// Tokens dropped because their key generation was rotated.
    pub(crate) stale_tokens_dropped: u64,
    /// Log heads refused because their witnesses cosigned them too long ago.
    pub(crate) stale_log_heads: u64,
    /// The latest such refusal was not followed by a fresh head (memory
    /// only): its alarm was raised.
    pub(crate) log_stale: bool,
    pub(crate) backup_log: crate::model::BackupLogCounts,
    pub(crate) kt: crate::model::KtCounts,
    pub(crate) receipts_sent: u64,
    pub(crate) receipts_carried: u64,
    /// Feed records received since start (diagnostics only).
    pub(crate) feed_counts: FeedCounts,
    /// Items of our conversations that were dropped, by reason
    /// (diagnostics: a drop is never silent).
    pub(crate) drops: DropCounts,
    /// Parcels received and not taken yet (memory only).
    pub(crate) parcels: Vec<parcel::ReceivedParcel>,
    /// Recovery phrase shown and not yet confirmed (memory only).
    pub(crate) pending_recovery: Option<recovery::PendingRecovery>,
    /// Failures in a row to learn whether the account has recovery words,
    /// and the next try (memory only).
    pub(crate) recovery_retry: (u32, u64),
    /// Runs [`recovery::LATE_REQUEST_MS`] from the last words sent, or from
    /// the first question after a restart (memory only).
    pub(crate) words_late: Option<futures::future::LocalBoxFuture<'static, ()>>,
    /// Canonical login and shown name of a sign-up whose end was not heard
    /// (memory only): the login that follows takes the name.
    pub(crate) signing_up: Option<(String, String)>,
    /// Created from a signed configuration (checked against the log).
    pub(crate) signed_config: bool,
    /// A plane announced another signed configuration in `WELCOME`.
    pub(crate) config_outdated: std::cell::Cell<bool>,
    /// Last request id on the feed connections (one counter, so an answer
    /// names its request whichever connection carries it).
    pub(crate) feed_rid: u64,
    /// Entries the feed connections watch now (diagnostics only).
    pub(crate) watch_entries: usize,
    /// Feed position from which items reach this client live: the feed
    /// connections had caught up once, with no entry added since, so every
    /// item at or past it was deposited after that moment and pushed at
    /// once (memory only).
    pub(crate) live_from: Option<u64>,
    /// Consecutive refusals of the feed (watch limit, rate), for the
    /// backoff; no feed connection before `feed_retry_at`.
    pub(crate) feed_refusals: u32,
    pub(crate) feed_retry_at: u64,
    /// Inclusion proofs of our deposits refused or not yet possible, by
    /// deposit id (memory only).
    pub(crate) own_proof_misses: HashMap<[u8; 16], u32>,
    /// When each own deposit was first seen acknowledged, by deposit id
    /// (memory only): the feed brings it back to us before the request
    /// channel is asked to prove it.
    pub(crate) acked_at: HashMap<[u8; 16], u64>,
    /// Feed checkpoints held until the witnesses cosign an anchor that
    /// allows them, oldest first (memory only, at most
    /// [`feedconn::UNWITNESSED_KEPT`]).
    pub(crate) unwitnessed: std::collections::VecDeque<Vec<u8>>,
    /// Witness cosignatures received, by tree head `(epoch, tree_size)`
    /// (`FEED_COSIGNATURE` bodies, memory only, at most
    /// [`feedconn::COSIGNED_KEPT`] heads).
    pub(crate) cosignatures: std::collections::BTreeMap<(u64, u64), Vec<Vec<u8>>>,
    /// Signed time of the next anchor the witnesses must have cosigned
    /// before a later feed checkpoint is trusted (memory only; a new feed
    /// connection starts from its first checkpoint).
    pub(crate) witness_due: Option<u64>,
    /// Server time the latest slot connection opened: an anchor before it
    /// is not awaited (its cosignatures went to the connections open then).
    pub(crate) witness_floor: u64,
    /// Failed self updates in a row and the next attempt, per group
    /// (memory only).
    pub(crate) key_update_retry: HashMap<Vec<u8>, (u32, u64)>,
    /// Typing indicator: open conversation, signal labels, peers typing
    /// (memory only).
    pub(crate) typing: typing::Typing,
    /// Background replays of the retry queue that failed in a row, and the
    /// next one (memory only).
    pub(crate) retry_backoff: (u32, u64),
    /// Consecutive session rotation failures for another reason than the
    /// transport (memory only: a restart retries fast once).
    pub(crate) session_rotation_failures: u32,
    /// Since when the known head is ahead of the feed connection, and the
    /// checkpoint request sent to it about that (time sent).
    pub(crate) feed_behind_since: Option<u64>,
    pub(crate) feed_probe_at: Option<u64>,
    /// The default public channel, when configured (every account reads
    /// it).
    pub(crate) channel: Option<channel::ChannelReader>,
    /// User-created channels this account follows.
    pub(crate) followed: Vec<channel::ChannelReader>,
    /// Transfers in progress and cache blobs not yet exported (memory
    /// only).
    pub(crate) transfers: media::MediaRuntime,
    /// Calls of this device (memory only).
    pub(crate) calls: calls::Calls,
    /// Epoch keys watched for the group engine (memory only).
    pub(crate) group_watch: Vec<crate::label::EpochKeys>,
    /// Parcel keys the caller watches (memory only).
    pub(crate) parcel_watch: Vec<crate::label::EpochKeys>,
    /// The household's transport (memory only).
    pub(crate) household_live: household_feed::HouseholdLive,
    /// Verified items under those labels, not yet taken.
    pub(crate) group_items: std::collections::VecDeque<crate::feed::VerifiedItem>,
    /// Labels of our latest group deposits, to know them when the feed
    /// brings them back (memory only, at most [`groupfeed::MAX_OWN_GROUP_LABELS`]).
    pub(crate) own_group_labels: std::collections::VecDeque<[u8; 32]>,
    /// The feed connection brought every stored item of our entries and no
    /// slot is being fetched on another one (memory only).
    pub(crate) feed_complete: bool,
    /// Items of Kêr rooms read before everything ahead of them was, by
    /// position, with their room ([`Client::on_verified`]). Memory only:
    /// the saved state has not handled them ([`Client::export_state`]).
    pub(crate) ker_held: std::collections::BTreeMap<u64, (crate::model::ConversationId, crate::feed::VerifiedItem)>,
    /// No answer to a download while reading the items at hand: the others
    /// wait for the next try instead of a timeout each (memory only).
    pub(crate) no_answer: Option<CoreError>,
    /// Slot of the item that last moved a Kêr room to another epoch: the
    /// items of that epoch come from there on (memory only).
    pub(crate) ker_epoch_from: Option<u64>,
    /// Tests without a feed: what [`Client::feed_read_until`] answers.
    #[cfg(test)]
    pub(crate) read_until: Option<Option<u64>>,
    /// Tests: the deposit queue takes nothing.
    #[cfg(test)]
    pub(crate) queue_refuses: bool,
    /// Tests without a network: the bundle each pointer names, by its
    /// position.
    #[cfg(test)]
    pub(crate) bundles: std::collections::BTreeMap<u64, Vec<u8>>,
    /// The id our next message is sent under, as a modified client would
    /// choose it.
    #[cfg(any(test, feature = "hostile"))]
    pub(crate) next_sent_id: Option<crate::model::SentId>,
    /// Group conversations of this client.
    pub(crate) held_groups: Vec<groups::HeldGroup>,
    /// KeyPackages made for groups not joined yet.
    pub(crate) group_joins: Vec<groups::PendingJoin>,
    /// The next created group's leaf, made ahead (memory only).
    pub(crate) prepared_leaf: Option<groups::PreparedLeaf>,
    pub(crate) group_duties: group_invites::GroupDuties,
    /// No request-channel proof of the feed's unbased checkpoints before
    /// this time (after a transient failure).
    pub(crate) unbased_retry_at: u64,
    /// Last frame of the feed connection, or its opening.
    pub(crate) feed_heard_at: u64,
    /// When the final checkpoints of the epochs crossed are asked (0: not
    /// scheduled; memory only).
    pub(crate) epochs_check_at: u64,
}

/// An event waiting for the platform: a state event with the conversation
/// it is about (alarms about one contact), or a typed call event (calls
/// have no JSON-era event).
#[derive(Clone, Debug)]
pub(crate) enum QueuedEvent {
    State { event: ClientEvent, conversation: Option<String> },
    Call(crate::model::ClientEvent),
}

pub use crate::model::{Diagnostics, DropCounts, FeedCounts};

impl Client {
    /// Creates a client from its configuration and optional persisted
    /// state (as returned by [`Client::export_state`]).
    pub fn new(config: ClientConfig, platform: Box<dyn Platform>, persisted: Option<&[u8]>) -> Result<Self> {
        let keys = config.keys()?;
        let slots = config.slot_params()?;
        let (state, provider, group_section) = match persisted {
            Some(bytes) => {
                let mut d = decode_state(bytes)?;
                let provider = open_mls(&mut d.persisted)?;
                (d.persisted.state, provider, d.section)
            }
            None => (ClientState::new(config.feed_id), Provider::default(), groups::GroupSection::default()),
        };
        if state.feed.feed_id != config.feed_id {
            return Err(CoreError::Config(crate::signedconfig::ConfigFault::Invalid));
        }
        let device = match &state.device {
            Some(record) => Some(Device::restore(&provider, record.clone())?),
            None => None,
        };
        let verifier = FeedVerifier::new(keys.checkpoint.clone(), state.feed.clone(), state.ext.feed_progress.clone())
            .with_anchor_ms(config.anchor_ms);
        let channel = match (&keys.channel, &config.channel) {
            (Some(trust), Some(c)) => Some(channel::ChannelReader::load(trust.clone(), c, state.ext.channel.as_ref())?),
            _ => None,
        };
        let followed = channel::load_followed(&config, &keys, &state.ext.followed_channels)?;
        let mut client = Self {
            config,
            keys,
            slots,
            clock_offset_ms: std::cell::Cell::new(0),
            checkpoint_interval_ms: std::cell::Cell::new(2_000),
            platform,
            provider,
            device,
            personas: HashMap::new(),
            leaves: HashMap::new(),
            enrollee: None,
            restore_drops: Vec::new(),
            pairing: None,
            pair_attempts: crate::household::pairing::Attempts::default(),
            restore_waiting: Vec::new(),
            state,
            messages: message_store::MessageStore::default(),
            verifier,
            events: Vec::new(),
            poste: None,
            entry_maps: Vec::new(),
            dirty: false,
            last_error: None,
            login_refill_failures: 0,
            witness_waits: 0,
            log_synced_ms: 0,
            stale_tokens_dropped: 0,
            stale_log_heads: 0,
            log_stale: false,
            backup_log: crate::model::BackupLogCounts::default(),
            kt: crate::model::KtCounts::default(),
            receipts_sent: 0,
            receipts_carried: 0,
            feed_counts: FeedCounts::default(),
            drops: DropCounts::default(),
            parcels: Vec::new(),
            pending_recovery: None,
            recovery_retry: (0, 0),
            words_late: None,
            signing_up: None,
            signed_config: false,
            config_outdated: std::cell::Cell::new(false),
            feed_rid: 1,
            watch_entries: 0,
            live_from: None,
            feed_refusals: 0,
            feed_retry_at: 0,
            own_proof_misses: HashMap::new(),
            acked_at: HashMap::new(),
            unwitnessed: std::collections::VecDeque::new(),
            cosignatures: std::collections::BTreeMap::new(),
            witness_due: None,
            witness_floor: 0,
            key_update_retry: HashMap::new(),
            typing: typing::Typing::default(),
            retry_backoff: (0, 0),
            session_rotation_failures: 0,
            feed_behind_since: None,
            feed_probe_at: None,
            channel,
            followed,
            transfers: media::MediaRuntime::default(),
            calls: calls::Calls::default(),
            group_watch: Vec::new(),
            parcel_watch: Vec::new(),
            household_live: household_feed::HouseholdLive::default(),
            group_items: std::collections::VecDeque::new(),
            own_group_labels: std::collections::VecDeque::new(),
            feed_complete: false,
            ker_held: std::collections::BTreeMap::new(),
            no_answer: None,
            ker_epoch_from: None,
            #[cfg(test)]
            read_until: None,
            #[cfg(test)]
            queue_refuses: false,
            #[cfg(test)]
            bundles: std::collections::BTreeMap::new(),
            #[cfg(any(test, feature = "hostile"))]
            next_sent_id: None,
            held_groups: Vec::new(),
            group_joins: Vec::new(),
            prepared_leaf: None,
            group_duties: group_invites::GroupDuties::default(),
            unbased_retry_at: 0,
            feed_heard_at: 0,
            epochs_check_at: 0,
        };
        client.stop_interrupted_uploads();
        client.load_personas()?;
        client.load_epochs()?;
        client.load_final_cosignatures();
        client.import_groups(group_section)?;
        client.backlog_changed();
        Ok(client)
    }

    /// The state to persist (encrypt it before storing), without the
    /// messages: those are exported by page
    /// ([`Client::export_message_pages`]).
    pub fn export_state(&mut self) -> Result<Vec<u8>> {
        self.state.feed = self.verifier.state().clone();
        self.state.ext.feed_progress = self.verifier.progress_without(self.ker_held.keys().copied());
        self.state.ext.channel = self.channel.as_ref().map(channel::ChannelReader::record).transpose()?;
        channel::save_followed(&self.followed, &mut self.state.ext.followed_channels)?;
        let mls = self.provider.to_bytes()?;
        let groups = self.export_groups()?;
        self.dirty = false;
        // The slots of the items that wait in memory are watched again.
        let floor = self.state.ext.watch_from_slot;
        let waiting = self.ker_held.values().map(|(_, item)| self.slot_of(&item.label)).min();
        self.state.ext.watch_from_slot = floor.map(|f| waiting.map_or(f, |w| f.min(w)));
        let encoded = encode_state(&self.state, &mls, &groups);
        self.state.ext.watch_from_slot = floor;
        encoded
    }

    /// [`Self::export_state`] as written before [`PersistedRef`]: through a
    /// copy of the state and one buffer per part.
    #[cfg(test)]
    pub(crate) fn export_state_copy(&mut self) -> Result<Vec<u8>> {
        self.state.feed = self.verifier.state().clone();
        self.state.ext.feed_progress = self.verifier.progress().clone();
        self.state.ext.channel = self.channel.as_ref().map(channel::ChannelReader::record).transpose()?;
        channel::save_followed(&self.followed, &mut self.state.ext.followed_channels)?;
        let persisted = Persisted { state: self.state.clone(), mls: self.provider.to_bytes()?.to_vec() };
        let groups = self.export_groups()?;
        self.dirty = false;
        let body = postcard::to_allocvec(&persisted).map_err(|_| CoreError::Serialization)?;
        let section = postcard::to_allocvec(&groups).map_err(|_| CoreError::Serialization)?;
        let ext = serde_json::to_vec(&persisted.state.ext).map_err(|_| CoreError::Serialization)?;
        let len = u32::try_from(body.len()).map_err(|_| CoreError::TooLarge)?.to_be_bytes();
        let section_len = u32::try_from(section.len()).map_err(|_| CoreError::TooLarge)?.to_be_bytes();
        Ok([STATE_MAGIC.as_slice(), &STATE_BLOB_VERSION.to_be_bytes(), &len, &body, &section_len, &section, &ext].concat())
    }

    /// True when the state changed since the last export.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Takes the pending UI events.
    pub fn drain_events(&mut self) -> Vec<ClientEvent> {
        std::mem::take(&mut self.events)
            .into_iter()
            .filter_map(|q| match q {
                QueuedEvent::State { event, .. } => Some(event),
                QueuedEvent::Call(_) => None,
            })
            .collect()
    }

    /// Takes the pending UI events, typed (alarms name their conversation
    /// when known).
    pub fn take_events(&mut self) -> Vec<crate::model::ClientEvent> {
        std::mem::take(&mut self.events)
            .into_iter()
            .filter_map(|q| match q {
                QueuedEvent::State { event, conversation } => {
                    crate::model::ClientEvent::from_state_about(&event, conversation.as_deref())
                }
                QueuedEvent::Call(event) => Some(event),
            })
            .collect()
    }

    pub(crate) fn push_event(&mut self, event: ClientEvent) {
        self.events.push(QueuedEvent::State { event, conversation: None });
    }

    #[must_use]
    pub fn state(&self) -> &ClientState {
        &self.state
    }

    #[must_use]
    pub fn feed_state(&self) -> &FeedState {
        self.verifier.state()
    }

    pub(crate) fn now(&self) -> u64 {
        self.platform.now_ms()
    }

    pub(crate) fn today(&self) -> u32 {
        day_of(self.now())
    }

    /// Creates the device (identity key + certified MLS signer) if needed.
    pub fn ensure_device(&mut self) -> Result<()> {
        if self.device.is_none() {
            let device = Device::create(&self.provider, self.today())?;
            self.state.device = Some(device.record.clone());
            self.device = Some(device);
            self.dirty = true;
        }
        Ok(())
    }

    pub(crate) fn device(&self) -> Result<&Device> {
        self.device.as_ref().ok_or(CoreError::State("no device"))
    }

    /// Our identity fingerprint input.
    pub fn identity_public(&self) -> Result<[u8; 32]> {
        Ok(self.device()?.identity_public())
    }

    /// Runs `f` with the identity key, which never leaves the client: the
    /// copy decoded here is zeroized when dropped (slh-dsa `ZeroizeOnDrop`).
    fn with_identity_key<T>(&self, f: impl FnOnce(&crate::sig::IdentityKey) -> T) -> Result<T> {
        let secret = &self.device()?.record.identity_secret;
        if secret.is_empty() {
            return Err(CoreError::State("no identity key on this device"));
        }
        Ok(f(&crate::sig::IdentityKey::from_bytes(secret)?))
    }

    /// The household authority grants `device` a capability to accept
    /// `uses` invitations; only the signed grant comes out.
    pub fn grant_capability(
        &self,
        delegator: &mut crate::household::delegate::Delegator,
        device: crate::household::enrol::DeviceId,
        uses: u8,
        today: u32,
    ) -> std::result::Result<crate::household::delegate::Delegation, crate::household::enrol::CertifyError> {
        use crate::household::enrol::CertifyError;
        self.with_identity_key(|ik| delegator.grant(ik, device, uses, today)).map_err(CertifyError::Core)?
    }

    /// The household authority records a device's report of capability
    /// uses (checked against the contact keys it derives).
    pub fn record_capability_use(
        &self,
        delegator: &mut crate::household::delegate::Delegator,
        requester: crate::household::enrol::DeviceId,
        msg: &crate::household::delegate::Delegation,
        today: u32,
    ) -> std::result::Result<crate::household::delegate::UseOutcome, crate::household::enrol::CertifyError> {
        use crate::household::enrol::CertifyError;
        self.with_identity_key(|ik| delegator.record_use(ik, requester, msg, today))
            .map_err(CertifyError::Core)?
            .map_err(CertifyError::Refused)
    }

    /// The household authority revokes a removed device's delegated contact
    /// keys: each revocation is logged at its own random time within a few
    /// hours, so the log does not group the keys of one device. Returns
    /// how many were queued.
    pub fn revoke_delegated_keys(&mut self, delegator: &crate::household::delegate::Delegator, device: crate::household::enrol::DeviceId) -> Result<usize> {
        let revocations = self.with_identity_key(|ik| delegator.revocations(ik, device))??;
        self.queue_revocations(revocations)
    }

    /// Public half of the household's usual contact key in conversation `id`.
    pub fn household_contact_key(&self, id: &crate::household::enrol::GroupId) -> Result<[u8; crate::sig::SLHDSA_PK_LEN]> {
        Ok(self.with_identity_key(|ik| crate::household::restore::contact_key_for(ik, id))??.public())
    }

    /// 60-digit safety number with a contact.
    pub fn safety_number(&self, contact_id: &str) -> Result<String> {
        let contact = self
            .state
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .ok_or(CoreError::NotFound)?;
        Ok(crate::identity::safety_number(&self.own_key_for(contact_id)?, &contact.peer_ik))
    }

    /// The same safety number as 8 words from the EFF large wordlist.
    pub fn safety_words(&self, contact_id: &str) -> Result<Vec<String>> {
        let contact = self
            .state
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .ok_or(CoreError::NotFound)?;
        let words = crate::identity::safety_words(&self.own_key_for(contact_id)?, &contact.peer_ik);
        Ok(words.iter().map(|w| (*w).to_owned()).collect())
    }

    /// Marks a contact as verified after an out-of-band comparison of the
    /// key `compared` ([`Safety::key`](contacts::Safety)), or not verified
    /// (`None`). `Conflict` when the contact's key is not that one any
    /// more. A verification clears the key-changed mark.
    pub fn set_verified(&mut self, contact_id: &str, compared: Option<&crate::model::ContactKeyId>) -> Result<()> {
        let verified = compared.is_some();
        if let Some(key) = compared {
            if key.as_bytes() != &self.peer_key_of(contact_id)? {
                return Err(CoreError::Conflict("the contact's key changed again"));
            }
        }
        self.state.adopt_key_approvals();
        let contact = self.state.contact_mut(contact_id).ok_or(CoreError::NotFound)?;
        let approved = (verified || contact.verified).then_some(contact.peer_ik);
        contact.verified = verified;
        if let Some(key) = approved {
            self.approve_key(contact_id, Some(key));
        }
        if let Some(key) = compared {
            self.note_check(key.as_bytes(), crate::household::sync::latest::CHECK_MATCHED);
        }
        if verified {
            self.state.ext.key_changed.retain(|c| c != contact_id);
            self.state.ext.key_changed_at.retain(|(c, _)| c != contact_id);
        }
        self.dirty = true;
        Ok(())
    }

    /// Whether the last check of the key the contact has now said that the
    /// numbers do not match, here or on the device this one was set up from.
    #[must_use]
    pub fn last_check_failed(&self, contact_id: &str) -> bool {
        self.peer_key_of(contact_id).is_ok_and(|key| self.key_failed(&key))
    }

    /// Whether the contact's key changed since the user last verified it.
    #[must_use]
    pub fn key_changed(&self, contact_id: &str) -> bool {
        self.state.ext.key_changed.iter().any(|c| c == contact_id)
    }

    /// When this device learned of that change; `None` when the state is
    /// older than the record.
    #[must_use]
    pub fn key_changed_ms(&self, contact_id: &str) -> Option<u64> {
        self.state.ext.key_changed_at.iter().find(|(c, _)| c == contact_id).map(|(_, at)| *at)
    }

    pub(crate) async fn reaction_delay(&self) {
        let (lo, hi) = self.config.reaction_delay_ms;
        if hi == 0 {
            return;
        }
        let span = hi.saturating_sub(lo).max(1);
        let delay = lo + crate::kdf::random_below(span).unwrap_or(0);
        self.platform.sleep(delay).await;
    }

    /// Diagnostic counters (no secret, no content).
    #[must_use]
    pub fn diagnostics(&self) -> Diagnostics {
        let feed = self.verifier.state();
        Diagnostics {
            open_invites: self.state.invites.iter().filter(|i| !i.used).count(),
            live_epochs: self.state.groups.iter().map(|g| g.epochs.len()).sum(),
            watch_entries: self.watch_entries,
            watch_left_out: self.entry_maps.iter().map(|m| m.left_out).max().unwrap_or(0),
            counter_gaps: self.state.ext.counter_gaps.len(),
            retry_items: self.state.retry.len() + self.state.ext.deferred_commits.len(),
            pending_deposits: self.state.pending.len(),
            tokens: self.state.tokens.len(),
            feed_initialized: feed.initialized,
            feed_epoch: feed.epoch,
            feed_size: feed.tree_size(),
            unverified_items: self.verifier.pending_len(),
            login_refill_failures: self.login_refill_failures,
            witness_waits: self.witness_waits,
            stale_tokens_dropped: self.stale_tokens_dropped,
            stale_log_heads: self.stale_log_heads,
            receipts_sent: self.receipts_sent,
            receipts_carried: self.receipts_carried,
            last_error: self.last_error.clone(),
            feed_counts: self.feed_counts,
            drops: self.drops,
            channel: self.channel.as_ref().map(channel::ChannelReader::counts).unwrap_or_default(),
            calls: self.calls.counts(),
            backup_log: self.backup_log,
            kt: self.kt,
        }
    }

    pub(crate) fn alarm(&mut self, alarm: crate::model::Alarm) {
        self.events.push(QueuedEvent::State {
            event: ClientEvent::Alarm { kind: alarm.kind() },
            conversation: None,
        });
    }

    /// The Poste showed this client two trees for one size. Which one is
    /// forked cannot be told, so nothing more from the feed is processed
    /// (and shown) until the user acknowledges the alarm; raised once.
    pub(crate) fn split_view_seen(&mut self) {
        if !self.state.ext.feed_split_view {
            self.state.ext.feed_split_view = true;
            self.dirty = true;
            self.alarm(crate::model::Alarm::FeedSplitView);
        }
    }

    /// A split view of the feed was seen and not yet acknowledged: the feed
    /// is not followed meanwhile.
    #[must_use]
    pub fn feed_split_view(&self) -> bool {
        self.state.ext.feed_split_view
    }

    /// The user acknowledged the split view alarm: the feed is followed
    /// again from the items already handled, trusting the next signed
    /// checkpoint as a new anchor. A split view seen again raises the alarm
    /// again.
    pub fn acknowledge_feed_split_view(&mut self) {
        if self.state.ext.feed_split_view {
            self.state.ext.feed_split_view = false;
            self.verifier.reanchor();
            self.dirty = true;
        }
    }

    /// An alarm about one conversation.
    pub(crate) fn alarm_about(&mut self, alarm: crate::model::Alarm, contact_id: &str) {
        self.events.push(QueuedEvent::State {
            event: ClientEvent::Alarm { kind: alarm.kind() },
            conversation: Some(contact_id.to_owned()),
        });
    }
}

/// Encodes an invitation secret for a link.
#[must_use]
pub fn encode_invite(secret: &[u8; 32]) -> String {
    B64URL.encode(secret)
}

/// Parses an invitation link or bare secret.
pub fn decode_invite(link: &str) -> Result<[u8; 32]> {
    let tail = link.rsplit("invite=").next().unwrap_or(link).trim();
    B64URL
        .decode(tail)
        .map_err(|_| CoreError::Invalid)?
        .try_into()
        .map_err(|_| CoreError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn witness() -> String {
        B64.encode(crate::sig::MlDsa65Key::from_seed(&[7; 32]).public())
    }

    fn with_channel(channel: Value, witnesses: &[String]) -> Result<ClientConfig> {
        let mut config: Value = serde_json::from_str(include_str!("../../tests/data/v1/client-config.json")).unwrap();
        config["witnesses"] = json!(witnesses);
        config["witnessThreshold"] = json!(1);
        config["channel"] = channel;
        let config: ClientConfig = serde_json::from_value(config).map_err(|_| CoreError::Serialization)?;
        config.validate().map(|()| config)
    }

    /// With several witnesses, a client refuses a threshold whose
    /// quorums may share only a lying witness (`2t - N >= 2`). A single
    /// witness is the server's own, when no independent one is configured.
    #[test]
    fn witness_quorums_must_survive_one_corrupt_witness() {
        let keys: Vec<String> = (0..4u8).map(|i| B64.encode(crate::sig::MlDsa65Key::from_seed(&[i; 32]).public())).collect();
        let config = |n: usize, t: u32, channel: Option<u32>| {
            let mut config: Value = serde_json::from_str(include_str!("../../tests/data/v1/client-config.json")).unwrap();
            config["witnesses"] = json!(keys[..n]);
            config["witnessThreshold"] = json!(t);
            if let Some(c) = channel {
                config["channel"] = json!({"root": B64.encode([3u8; 32]), "feedId": 2, "cosignaturesUrl": "https://qxp.test/c", "witnessThreshold": c});
            }
            serde_json::from_value::<ClientConfig>(config).unwrap().validate()
        };
        for (n, t, c) in [(1, 1, Some(1)), (2, 2, None), (3, 3, None), (4, 3, Some(3)), (4, 4, Some(4))] {
            assert!(config(n, t, c).is_ok(), "{n} witnesses, threshold {t}, channel {c:?}");
        }
        for (n, t, c) in [(3, 2, None), (4, 2, None), (4, 3, Some(2)), (2, 1, None)] {
            assert!(config(n, t, c).is_err(), "{n} witnesses, threshold {t}, channel {c:?}");
        }
        // No witness required at all: the operator alone would vouch for
        // every head. Refused as an invalid configuration.
        for n in [0, 1, 4] {
            assert_eq!(config(n, 0, None), Err(CoreError::Config(crate::signedconfig::ConfigFault::Invalid)), "{n} witnesses, threshold 0");
        }
    }

    /// The cosigned anchors come at most two hours per witness required
    /// apart, on the anchor grid; absent, the longest.
    #[test]
    fn witness_anchors_are_at_most_two_hours_per_witness_apart() {
        let keys: Vec<String> = (0..4u8).map(|i| B64.encode(crate::sig::MlDsa65Key::from_seed(&[i; 32]).public())).collect();
        let config = |n: usize, t: u32, period: Option<u64>| {
            let mut config: Value = serde_json::from_str(include_str!("../../tests/data/v1/client-config.json")).unwrap();
            config["witnesses"] = json!(keys[..n]);
            config["witnessThreshold"] = json!(t);
            if let Some(p) = period {
                config["witnessAnchorMs"] = json!(p);
            }
            let config = serde_json::from_value::<ClientConfig>(config).unwrap();
            config.validate().map(|()| config.witness_anchor_ms())
        };
        assert_eq!(config(1, 1, None), Ok(2 * 3_600_000));
        assert_eq!(config(4, 3, None), Ok(6 * 3_600_000));
        assert_eq!(config(4, 3, Some(900_000)), Ok(900_000));
        let refused = Err(CoreError::Config(crate::signedconfig::ConfigFault::Invalid));
        for (n, t, period) in [(1, 1, 0), (1, 1, 3 * 3_600_000), (4, 3, 7 * 3_600_000), (1, 1, 1_000_000)] {
            assert_eq!(config(n, t, Some(period)), refused, "{n} witnesses, threshold {t}, period {period}");
        }
    }

    #[test]
    fn channel_configuration_is_checked() {
        let root = B64.encode([3u8; 32]);
        let good = json!({"root": root, "feedId": 2, "cosignaturesUrl": "https://qxp.test/v2/poste/channel-cosignatures"});
        let config = with_channel(good.clone(), &[witness()]).unwrap();
        let channel = config.channel.unwrap();
        assert_eq!((channel.feed_id, channel.witness_threshold), (2, 1));
        assert!(with_channel(Value::Null, &[witness()]).unwrap().channel.is_none(), "no channel");

        let changed = |field: &str, value: Value| {
            let mut c = good.clone();
            c[field] = value;
            c
        };
        let refused = [
            ("short root", changed("root", json!(B64.encode([3u8; 31]))), vec![witness()]),
            ("root not base64", changed("root", json!("not base64!")), vec![witness()]),
            ("feed id of the label feed", changed("feedId", json!(1)), vec![witness()]),
            ("not an HTTP URL", changed("cosignaturesUrl", json!("ftp://qxp.test/c")), vec![witness()]),
            ("threshold 0", changed("witnessThreshold", json!(0)), vec![witness()]),
            ("threshold above the witnesses", changed("witnessThreshold", json!(2)), vec![witness()]),
            ("no witness", good.clone(), vec![]),
            ("bad witness key", good.clone(), vec![B64.encode([1u8; 40])]),
            ("unknown field", changed("rootKey", json!(root)), vec![witness()]),
            ("missing URL", json!({"root": root, "feedId": 2}), vec![witness()]),
        ];
        for (what, channel, witnesses) in refused {
            assert!(with_channel(channel, &witnesses).is_err(), "{what}");
        }
    }
}

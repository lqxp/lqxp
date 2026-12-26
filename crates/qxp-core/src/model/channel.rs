//! The default public channel as the user interface sees it.

use serde::{Deserialize, Serialize};

use super::ids::Day;

/// Who removed a post.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum ChannelRemoval {
    /// The moderator who wrote it.
    Moderator,
    /// The channel owner (root key).
    Owner,
}

/// One post, covered by a witnessed head of the channel log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ChannelPostView {
    /// Leaf index of the post in the channel log (unique, increasing).
    pub index: u64,
    /// Display name of the moderator's certificate when the post was read.
    pub author: String,
    /// Base64url SHA-256 of the moderator's key.
    pub moderator: String,
    pub day: Day,
    pub reply_to: Option<u64>,
    pub text: String,
    /// Set when the post was removed; its text is then empty.
    pub removed: Option<ChannelRemoval>,
    /// Posted under this account's moderator key (it may retract it).
    pub mine: bool,
}

/// Posts older than a cursor, oldest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ChannelPage {
    pub posts: Vec<ChannelPostView>,
    /// Pass it as `before` for the next older page; absent at the start.
    pub before: Option<u64>,
}

/// Whether what the channel shows can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum ChannelHealth {
    Ok,
    /// The server showed this channel differently to different readers or
    /// went back: nothing is read until the user acknowledges it.
    SplitView,
    /// Posts covered by a signed head were missing twice in a row: later
    /// posts are not shown until they come.
    Withheld,
    /// A signed head is not cosigned by enough witnesses yet: its posts
    /// are held back while the reader asks again.
    AwaitingWitnesses,
    /// The witnesses' cosignatures did not come in time: newer posts are
    /// not shown until a cosigned head arrives.
    NotWitnessed,
    /// The last head was cosigned more than an hour ago: newer posts or a
    /// revocation may be held back. Shown posts may be out of date.
    Stale,
}

/// The default channel, which every account reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ChannelStatusView {
    /// Base64url channel id (`SHA-256("qxp/channel-id/v1" ‖ root key)`).
    pub channel: String,
    /// From the genesis entry; absent until it is verified.
    pub name: Option<String>,
    pub description: Option<String>,
    /// A reader connection is open (live posts are pushed).
    pub open: bool,
    pub health: ChannelHealth,
    /// Leaves covered by the last verified, witnessed head.
    pub tree_size: u64,
    /// Signing time of that head (ms since the Unix epoch).
    pub head_time_ms: Option<u64>,
    pub posts: u32,
}

/// A moderator of a followed channel, as its verified log shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ChannelModeratorView {
    /// Base64url moderator id.
    pub moderator: String,
    pub name: String,
    pub revoked: bool,
}

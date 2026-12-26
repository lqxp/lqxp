//! The server's local witness: the `qxp-witness` code with its own key
//! and state files in the key directory. It cosigns every log head, feed
//! checkpoint and channel head as soon as it exists, so a restored or
//! forked database gets no cosignature. Its key is the operator's, so
//! clients count it only when no independent witness is configured.

use std::path::Path;

use qxp_core::sig::MlDsa65Key;
pub use qxp_witness::*;

/// Key file of the local witness in the key directory, and its state
/// files (log heads, feed checkpoints, channel heads).
pub const LOCAL_WITNESS_KEY: &str = "local.witness";
pub const LOCAL_LOG_WITNESS_STATE: &str = "local-witness-log.json";
pub const LOCAL_FEED_WITNESS_STATE: &str = "local-witness-feed.json";
pub const LOCAL_CHANNEL_WITNESS_STATE: &str = "local-witness-channel.json";

/// Key of the local witness, created on first use.
pub fn local_key(key_dir: &Path) -> WitnessResult<MlDsa65Key> {
    load_key(&key_dir.join(LOCAL_WITNESS_KEY), true)
}

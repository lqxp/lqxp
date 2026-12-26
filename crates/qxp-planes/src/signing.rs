//! Operator signatures logged in the Vitrine: the signed client
//! configuration and web release entries.
//! Run on the Vitrine host (they need `vitrine.log` and
//! `vitrine.publish`); the entry is in the log before the bytes are
//! handed out, so a client never sees an unlogged configuration from an
//! honest operator.

use crate::config::PlanesConfig;
use crate::keys::{publish_secret, VitrineKeys};
use crate::vitrine::Publisher;
use crate::{today, PlaneError, PlaneResult};
use qxp_core::translog::LogEntry;

/// Signs `client_json` (the output of `client-config`, possibly edited:
/// `minWebVersion`, witnesses) as configuration number `seq`, valid for
/// `valid_days`, logs it, and returns the signed bytes. The Vitrine refuses
/// a `seq` not above every logged one.
pub async fn sign_config(config: &PlanesConfig, client_json: &[u8], seq: u64, valid_days: u32) -> PlaneResult<Vec<u8>> {
    let keys = VitrineKeys::load(&config.key_dir, false)?;
    // The configuration must name the log key that signs it.
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Named {
        log_key: String,
    }
    use base64::Engine as _;
    let named: Named = serde_json::from_slice(client_json).map_err(|_| PlaneError::State("client configuration: invalid JSON"))?;
    if base64::engine::general_purpose::STANDARD.decode(named.log_key.trim()).ok().as_deref() != Some(&keys.log.public()[..]) {
        return Err(PlaneError::State("client configuration: logKey is not this Vitrine's key"));
    }
    let client: qxp_core::client::ClientConfig =
        serde_json::from_slice(client_json).map_err(|_| PlaneError::State("client configuration: not a client configuration"))?;
    client.validate().map_err(|_| PlaneError::State("client configuration: a key, URL or threshold is invalid"))?;
    let channel = client.channel.as_ref().map(|c| (c.root.trim().to_owned(), c.feed_id));
    let served = config.channel_root.as_ref().map(|r| (r.trim().to_owned(), config.channel_feed_id));
    if channel != served {
        return Err(PlaneError::State("client configuration: channel differs from the one the Poste serves"));
    }
    if valid_days == 0 || valid_days > 366 {
        return Err(PlaneError::State("valid days out of range"));
    }
    let signed = qxp_core::signedconfig::sign(&keys.log, seq, today() + valid_days, client_json)?;
    let publisher = Publisher::new(&config.vitrine_url, publish_secret(&config.key_dir, false)?)?;
    publisher
        .publish(&LogEntry::SignedConfig {
            seq,
            digest: qxp_core::signedconfig::digest(&signed),
        })
        .await?;
    Ok(signed)
}

/// Logs a web release (version, SHA-256 of its manifest, SHA-256 of the
/// SLH-DSA key of its detached signature). Returns the log index.
pub async fn log_release(config: &PlanesConfig, version: &str, manifest_sha256: [u8; 32], slh_key_id: [u8; 32]) -> PlaneResult<u64> {
    if !qxp_core::translog::valid_version(version) {
        return Err(PlaneError::State("invalid release version"));
    }
    let publisher = Publisher::new(&config.vitrine_url, publish_secret(&config.key_dir, false)?)?;
    publisher
        .publish(&LogEntry::WebRelease {
            version: version.to_owned(),
            manifest_sha256,
            slh_key_id,
        })
        .await
}

//! Runtime configuration handed to the web client.
//!
//! `GET /app/runtime-config.json` is data, generated from the server config
//! with typed, bounded fields (never executable code). Schema 1
//! as read by the client (`src/config/runtimeSchema.ts`): `serverOrigin`,
//! `latestVersion` and the `qxp2` section.

use std::net::IpAddr;

use axum::http::{header, HeaderMap};
use serde::Serialize;

use crate::config::Config;

pub const RUNTIME_CONFIG_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeConfig {
    pub schema: u32,
    /// Origin of the server (`https://host[:port]`), empty when unknown.
    pub server_origin: String,
    /// Latest published app version, empty when not configured.
    pub latest_version: String,
    /// qxp.2 endpoints and pinned keys; absent when not offered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qxp2: Option<super::qxp2::Qxp2Public>,
}

pub fn is_valid_public_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':' | '[' | ']'))
}

/// Origin the browser used, from `Host` and a trusted `X-Forwarded-Proto`,
/// falling back to `https://<publicDomain>`.
pub fn public_origin(headers: &HeaderMap, configured_domain: &str) -> Option<String> {
    fn configured_fallback(configured_domain: &str) -> Option<String> {
        let configured = configured_domain.trim();
        if configured.is_empty() || !is_valid_public_host(configured) {
            return None;
        }
        Some(format!("https://{configured}"))
    }

    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());

    if let Some(host) = host {
        if !is_valid_public_host(host) {
            return configured_fallback(configured_domain);
        }
        let proto = match forwarded_proto(headers).as_deref() {
            Some("http") => "http",
            Some("https") => "https",
            _ => {
                let host_part = host.split(':').next().unwrap_or("");
                let is_local = host_part.eq_ignore_ascii_case("localhost")
                    || host_part == "127.0.0.1"
                    || host_part == "[::1]";
                let is_private = host_part
                    .parse::<IpAddr>()
                    .map(|ip| match ip {
                        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
                        IpAddr::V6(v6) => v6.is_loopback(),
                    })
                    .unwrap_or(false);
                if is_local || is_private {
                    "http"
                } else {
                    "https"
                }
            }
        };
        return Some(format!("{proto}://{host}"));
    }

    configured_fallback(configured_domain)
}

/// First value of `X-Forwarded-Proto`, lowercased, when it is http or https.
pub fn forwarded_proto(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| value == "http" || value == "https")
}

pub fn build(
    config: &Config,
    origin: Option<&str>,
    qxp2: Option<super::qxp2::Qxp2Public>,
) -> RuntimeConfig {
    let latest_version = config
        .network
        .latest_version
        .as_deref()
        .and_then(crate::web::version::normalize)
        .unwrap_or_default();
    RuntimeConfig {
        schema: RUNTIME_CONFIG_SCHEMA,
        server_origin: origin.unwrap_or_default().to_owned(),
        latest_version,
        qxp2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_config_values_are_dropped_and_only_known_fields_are_published() {
        let mut config = Config::default();
        config.network.latest_version = Some("<img>".into());
        let runtime = build(&config, Some("https://qxp.example"), None);
        assert_eq!(runtime.latest_version, "");
        let json = serde_json::to_value(&runtime).unwrap();
        let keys: Vec<&String> = json.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["latestVersion", "schema", "serverOrigin"]);
        config.network.latest_version = Some("v1.2.3".into());
        assert_eq!(build(&config, None, None).latest_version, "1.2.3");
    }
}

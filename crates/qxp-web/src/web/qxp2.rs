//! qxp.2 section of the runtime configuration.
//!
//! The operator generates the client configuration with
//! `qxp client-config` and points `[qxp2].clientConfig` at the file.
//! It is validated at startup with the same rules as the web client
//! (`src/config/runtimeSchema.ts`): an invalid file stops the server rather
//! than publishing a half-usable section. Published as `qxp2` in
//! `runtime-config.json`; the planes' origins join the CSP `connect-src`.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::config::ConfigError;

/// Largest accepted client configuration file.
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_URL_LEN: usize = 2048;

/// Decoded lengths of the pinned keys: hybrid statics (X25519 + ML-KEM-768),
/// ML-DSA-65 checkpoint key, SLH-DSA-SHA2-128s log key.
const GUICHET_STATIC_LEN: usize = 1216;
const POSTE_STATIC_LEN: usize = 1216;
const CHECKPOINT_KEY_LEN: usize = 1952;
const LOG_KEY_LEN: usize = 32;
/// ML-DSA-65 witness keys and their bound (as `qxp-core`).
const WITNESS_KEY_LEN: usize = 1952;
const MAX_WITNESSES: usize = 16;

/// File written by `qxp client-config` (`inviteBase` is ignored: the
/// web client derives it from its own location).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientConfigFile {
    guichet_url: String,
    poste_rpc_url: String,
    poste_feed_url: String,
    vitrine_url: String,
    guichet_static: String,
    poste_static: String,
    checkpoint_key: String,
    log_key: String,
    issuer: String,
    origin: String,
    feed_id: u32,
    #[serde(default)]
    #[allow(dead_code)]
    invite_base: Option<String>,
    /// Witness keys and how many cosignatures a log head needs.
    #[serde(default)]
    witnesses: Vec<String>,
    #[serde(default)]
    witness_threshold: u32,
}

/// The `qxp2` section as published.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Qxp2Public {
    pub enabled: bool,
    pub guichet_url: String,
    pub poste_rpc_url: String,
    pub poste_feed_url: String,
    pub vitrine_url: String,
    pub guichet_static: String,
    pub poste_static: String,
    pub checkpoint_key: String,
    pub log_key: String,
    pub issuer: String,
    pub origin: String,
    pub feed_id: u32,
    /// Witness public keys (base64 ML-DSA-65) and the number of distinct
    /// cosignatures a transparency log head needs, at least
    /// one.
    pub witnesses: Vec<String>,
    pub witness_threshold: u32,
    /// The signed configuration (base64 of the `qxp sign-config`
    /// file); the client verifies its signature and anti-replay rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_config: Option<String>,
}

impl Qxp2Public {
    /// Origins the page must be allowed to reach (CSP `connect-src`).
    #[must_use]
    pub fn connect_sources(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for raw in [&self.guichet_url, &self.poste_rpc_url, &self.poste_feed_url, &self.vitrine_url] {
            if let Ok(url) = Url::parse(raw) {
                let origin = url.origin().ascii_serialization();
                if origin != "null" && !out.contains(&origin) {
                    out.push(origin);
                }
            }
        }
        out
    }
}

fn invalid(field: &str) -> ConfigError {
    ConfigError::new(format!("[qxp2].clientConfig: invalid {field}"))
}

fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// `secure`/`plain` schemes; the plain one only on loopback (development).
fn check_url(raw: &str, secure: &str, plain: &str, field: &str) -> Result<String, ConfigError> {
    if raw.len() > MAX_URL_LEN {
        return Err(invalid(field));
    }
    let url = Url::parse(raw).map_err(|_| invalid(field))?;
    let host = url.host().ok_or_else(|| invalid(field))?;
    let scheme_ok = url.scheme() == secure || (url.scheme() == plain && is_loopback(&host));
    if !scheme_ok
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(field));
    }
    Ok(raw.to_owned())
}

fn check_key(raw: &str, len: usize, field: &str) -> Result<String, ConfigError> {
    match STANDARD.decode(raw) {
        Ok(bytes) if bytes.len() == len => Ok(raw.to_owned()),
        _ => Err(invalid(field)),
    }
}

fn check_host_name(raw: &str, field: &str) -> Result<String, ConfigError> {
    let ok = !raw.is_empty()
        && raw.len() <= 253
        && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && raw.as_bytes()[0].is_ascii_alphanumeric()
        && raw.as_bytes()[raw.len() - 1].is_ascii_alphanumeric();
    if ok {
        Ok(raw.to_owned())
    } else {
        Err(invalid(field))
    }
}

/// Validates the text of a client configuration file.
pub fn parse(text: &str) -> Result<Qxp2Public, ConfigError> {
    let file: ClientConfigFile =
        serde_json::from_str(text).map_err(|_| ConfigError::new("[qxp2].clientConfig: not a client configuration"))?;
    if file.feed_id == 0 {
        return Err(invalid("feedId"));
    }
    // Clients require at least one witness (the server's own when no
    // independent one is configured) and refuse a threshold of 0.
    if file.witnesses.len() > MAX_WITNESSES
        || usize::try_from(file.witness_threshold).map_or(true, |t| t > file.witnesses.len())
        || file.witness_threshold == 0
    {
        return Err(invalid("witnesses"));
    }
    let mut witnesses = Vec::with_capacity(file.witnesses.len());
    for key in &file.witnesses {
        let key = check_key(key, WITNESS_KEY_LEN, "witnesses")?;
        if witnesses.contains(&key) {
            return Err(invalid("witnesses"));
        }
        witnesses.push(key);
    }
    Ok(Qxp2Public {
        enabled: true,
        guichet_url: check_url(&file.guichet_url, "wss", "ws", "guichetUrl")?,
        poste_rpc_url: check_url(&file.poste_rpc_url, "wss", "ws", "posteRpcUrl")?,
        poste_feed_url: check_url(&file.poste_feed_url, "wss", "ws", "posteFeedUrl")?,
        vitrine_url: check_url(&file.vitrine_url, "https", "http", "vitrineUrl")?,
        guichet_static: check_key(&file.guichet_static, GUICHET_STATIC_LEN, "guichetStatic")?,
        poste_static: check_key(&file.poste_static, POSTE_STATIC_LEN, "posteStatic")?,
        checkpoint_key: check_key(&file.checkpoint_key, CHECKPOINT_KEY_LEN, "checkpointKey")?,
        log_key: check_key(&file.log_key, LOG_KEY_LEN, "logKey")?,
        issuer: check_host_name(&file.issuer, "issuer")?,
        origin: check_host_name(&file.origin, "origin")?,
        feed_id: file.feed_id,
        witnesses,
        witness_threshold: file.witness_threshold,
        signed_config: None,
    })
}

/// Checks the frame of a signed configuration file (`"QXCF"`, version 1,
/// lengths; the signature is the client's to verify) and returns it in
/// base64.
pub fn check_signed(bytes: &[u8]) -> Result<String, ConfigError> {
    const HEADER: usize = 4 + 1 + 8 + 4 + 4;
    const SIG: usize = 7856;
    let bad = || ConfigError::new("[qxp2].signedConfig: not a signed configuration (version 1)");
    let header = bytes.get(..HEADER).ok_or_else(bad)?;
    if &header[..4] != b"QXCF" || header[4] != 1 {
        return Err(bad());
    }
    let n = usize::try_from(u32::from_be_bytes([header[17], header[18], header[19], header[20]])).map_err(|_| bad())?;
    if n == 0 || bytes.len() != HEADER + n + SIG {
        return Err(bad());
    }
    Ok(STANDARD.encode(bytes))
}

/// Loads `[qxp2].signedConfig` (`None` when not configured).
pub fn load_signed(path: Option<&std::path::Path>) -> Result<Option<String>, ConfigError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let meta = std::fs::metadata(path)
        .map_err(|e| ConfigError::new(format!("[qxp2].signedConfig {}: {e}", path.display())))?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(ConfigError::new("[qxp2].signedConfig: file too large"));
    }
    let bytes = std::fs::read(path).map_err(|e| ConfigError::new(format!("[qxp2].signedConfig {}: {e}", path.display())))?;
    check_signed(&bytes).map(Some)
}

/// Loads `[qxp2].clientConfig` (`None` when qxp.2 is not configured).
pub fn load(path: Option<&std::path::Path>) -> Result<Option<Qxp2Public>, ConfigError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let meta = std::fs::metadata(path)
        .map_err(|e| ConfigError::new(format!("[qxp2].clientConfig {}: {e}", path.display())))?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(ConfigError::new("[qxp2].clientConfig: file too large"));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| ConfigError::new(format!("[qxp2].clientConfig {}: {e}", path.display())))?;
    parse(&text).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(n: usize) -> String {
        STANDARD.encode(vec![7u8; n])
    }

    fn file(overrides: &[(&str, serde_json::Value)]) -> String {
        let mut value = serde_json::json!({
            "guichetUrl": "wss://chat.example/v2/guichet/rpc",
            "posteRpcUrl": "wss://chat.example/v2/poste/rpc",
            "posteFeedUrl": "wss://chat.example/v2/poste/feed",
            "vitrineUrl": "https://vitrine.chat.example/v2/vitrine",
            "guichetStatic": b64(1216),
            "posteStatic": b64(1216),
            "checkpointKey": b64(1952),
            "logKey": b64(32),
            "issuer": "guichet.chat.example",
            "origin": "poste.chat.example",
            "feedId": 1,
            "inviteBase": "https://chat.example/#invite=",
            "witnesses": [b64(1952)],
            "witnessThreshold": 1
        });
        for (key, v) in overrides {
            value[*key] = v.clone();
        }
        value.to_string()
    }

    /// A threshold of 0, with or without witnesses: clients would require
    /// no cosignature, and they refuse such a configuration.
    #[test]
    fn witnesses_without_threshold_are_refused() {
        let text = file(&[("witnesses", serde_json::json!([b64(1952)])), ("witnessThreshold", serde_json::json!(0))]);
        assert!(parse(&text).is_err());
        let none = file(&[("witnesses", serde_json::json!([])), ("witnessThreshold", serde_json::json!(0))]);
        assert!(parse(&none).is_err());
    }

    #[test]
    fn signed_configuration_frames_are_checked() {
        let json = br#"{"logKey":"x"}"#;
        let mut good = b"QXCF\x01".to_vec();
        good.extend_from_slice(&5u64.to_be_bytes());
        good.extend_from_slice(&100u32.to_be_bytes());
        good.extend_from_slice(&u32::try_from(json.len()).unwrap().to_be_bytes());
        good.extend_from_slice(json);
        good.extend_from_slice(&[0u8; 7856]);
        assert_eq!(check_signed(&good).unwrap(), STANDARD.encode(&good));
        let mut v2 = good.clone();
        v2[4] = 2;
        assert!(check_signed(&v2).is_err());
        assert!(check_signed(&good[..good.len() - 1]).is_err());
        assert!(check_signed(b"QXCF").is_err());
        let mut public = parse(&file(&[])).unwrap();
        public.signed_config = Some("AAAA".into());
        assert_eq!(serde_json::to_value(&public).unwrap()["signedConfig"], "AAAA");
        assert!(serde_json::to_value(parse(&file(&[])).unwrap()).unwrap().get("signedConfig").is_none());
    }

    #[test]
    fn generated_file_is_published_with_its_origins() {
        let public = parse(&file(&[])).unwrap();
        assert!(public.enabled);
        assert_eq!(public.feed_id, 1);
        assert_eq!(
            public.connect_sources(),
            vec!["wss://chat.example".to_owned(), "https://vitrine.chat.example".to_owned()]
        );
        let json = serde_json::to_value(&public).unwrap();
        assert!(json.get("inviteBase").is_none());
        assert_eq!(json["posteFeedUrl"], "wss://chat.example/v2/poste/feed");
    }

    #[test]
    fn plaintext_only_on_loopback() {
        let local = file(&[
            ("guichetUrl", "ws://127.0.0.1:8090/v2/guichet/rpc".into()),
            ("vitrineUrl", "http://localhost:8091/v2/vitrine".into()),
        ]);
        assert!(parse(&local).is_ok());
        assert!(parse(&file(&[("guichetUrl", "ws://chat.example/v2/guichet/rpc".into())])).is_err());
        assert!(parse(&file(&[("vitrineUrl", "http://chat.example/v2/vitrine".into())])).is_err());
    }

    #[test]
    fn hostile_or_broken_values_stop_the_server() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("guichetUrl", "https://chat.example/v2/guichet/rpc".into()),
            ("posteRpcUrl", "wss://user:pw@chat.example/rpc".into()),
            ("posteFeedUrl", "wss://chat.example/feed#x".into()),
            ("vitrineUrl", "javascript:alert(1)".into()),
            ("guichetStatic", b64(1215).into()),
            ("posteStatic", "not base64!".into()),
            ("checkpointKey", b64(32).into()),
            ("logKey", b64(33).into()),
            ("issuer", "evil host".into()),
            ("origin", "-poste.example".into()),
            ("feedId", 0.into()),
            ("feedId", (-1).into()),
            ("feedId", "1".into()),
        ];
        for (field, value) in cases {
            assert!(parse(&file(&[(field, value.clone())])).is_err(), "{field} = {value}");
        }
        assert!(parse("{}").is_err());
        assert!(parse("not json").is_err());
    }

    #[test]
    fn absent_setting_means_no_section_and_missing_file_is_an_error() {
        assert_eq!(load(None).unwrap(), None);
        assert!(load(Some(std::path::Path::new("/nonexistent/qxp2-client.json"))).is_err());
    }

    #[test]
    fn witnesses_are_bounded_distinct_keys_with_a_reachable_threshold() {
        let key = |b: u8| serde_json::Value::String(STANDARD.encode(vec![b; WITNESS_KEY_LEN]));
        let ok = parse(&file(&[
            ("witnesses", serde_json::json!([key(1), key(2)])),
            ("witnessThreshold", serde_json::json!(2)),
        ]))
        .unwrap();
        assert_eq!(ok.witnesses.len(), 2);
        let json = serde_json::to_value(&ok).unwrap();
        assert_eq!(json["witnessThreshold"], 2);
        for bad in [
            vec![("witnesses", serde_json::json!([key(1)])), ("witnessThreshold", serde_json::json!(2))],
            vec![("witnesses", serde_json::json!([key(1), key(1)])), ("witnessThreshold", serde_json::json!(1))],
            vec![("witnesses", serde_json::json!(["AAAA"])), ("witnessThreshold", serde_json::json!(1))],
            vec![("witnesses", serde_json::json!([])), ("witnessThreshold", serde_json::json!(1))],
            vec![("witnesses", serde_json::json!((0..17).map(key).collect::<Vec<_>>()))],
        ] {
            assert!(parse(&file(&bad)).is_err(), "{bad:?}");
        }
    }
}

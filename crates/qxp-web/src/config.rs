use serde::Deserialize;
use std::{
    fmt,
    path::{Component, Path, PathBuf},
};
use tokio::fs;
use tracing::{info, warn};

/// Configuration of the web client (`files/config.*.toml`): where the web client
/// comes from (`[web]`), how it is served (`[api]`, `[network]`) and the
/// qxp.2 section of its runtime configuration (`[qxp2]`). Unknown keys are
/// refused.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub qxp2: Qxp2Config,
    pub web: WebConfig,
}

/// qxp.2 preview offered to the web client.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Qxp2Config {
    /// File written by `qxp client-config` (endpoints and pinned
    /// public keys). Unset: qxp.2 is not offered. Relative to the project.
    #[serde(default, rename = "clientConfig")]
    pub client_config: Option<String>,
    /// File written by `qxp sign-config`: the
    /// same configuration signed by the log key and logged. Published as
    /// `qxp2.signedConfig` (base64); clients prefer it.
    #[serde(default, rename = "signedConfig")]
    pub signed_config: Option<String>,
}

impl Qxp2Config {
    #[must_use]
    pub fn signed_config_path(&self) -> Option<PathBuf> {
        self.signed_config
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(resolve_project_path)
    }

    #[must_use]
    pub fn client_config_path(&self) -> Option<PathBuf> {
        self.client_config
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(resolve_project_path)
    }
}

/// Where the web client served under `/app/*` comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebSource {
    /// Signed release archive, verified and served from `web/releases/`.
    Release,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Absent means `release`: the server builds client code only when
    /// asked to.
    #[serde(default)]
    pub source: Option<WebSource>,
    #[serde(default = "default_web_directory")]
    pub directory: String,
    /// Release version to serve.
    #[serde(default)]
    pub version: String,
    /// Optional pin: SHA-256 of the release archive.
    #[serde(default)]
    pub sha256: String,
    /// Minisign public key (base64 key line or the two-line `.pub` file content).
    #[serde(default, rename = "publicKey")]
    pub public_key: String,
    /// SLH-DSA-SHA2-128s release public key (base64 of 32 bytes, from
    /// `qxp web release-keygen`); required with `source = "release"`.
    #[serde(default, rename = "slhPublicKey")]
    pub slh_public_key: String,
    /// Number of installed releases kept on disk (the one in use is never removed).
    #[serde(default = "default_web_keep")]
    pub keep: usize,
    /// Archive URL template; `{version}` is replaced, the signature is `<url>.minisig`.
    #[serde(default, rename = "releaseUrl")]
    pub release_url: String,
    /// Extra CSP `connect-src` origins (protocol planes on other hosts or ports).
    #[serde(default, rename = "extraConnectSrc")]
    pub extra_connect_src: Vec<String>,
    /// Send `Strict-Transport-Security` on `/app/*` when the request came over HTTPS.
    #[serde(default = "default_true")]
    pub hsts: bool,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            source: None,
            directory: default_web_directory(),
            version: String::new(),
            sha256: String::new(),
            public_key: String::new(),
            slh_public_key: String::new(),
            keep: default_web_keep(),
            release_url: String::new(),
            extra_connect_src: Vec::new(),
            hsts: true,
        }
    }
}

fn default_web_directory() -> String {
    "web".to_owned()
}

fn default_web_keep() -> usize {
    3
}

fn default_true() -> bool {
    true
}

const WEB_KEEP_MAX: usize = 20;
const WEB_RELEASE_URL_MAX: usize = 2048;
const WEB_EXTRA_CONNECT_SRC_MAX: usize = 16;

/// Validated `[web]` settings for `source = "release"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSettings {
    /// Normalized version (leading `v` removed).
    pub version: String,
    /// Lowercase hex SHA-256 of the archive, when pinned.
    pub sha256: Option<String>,
    /// Keys both release signatures must verify against.
    pub keys: ReleaseKeys,
    pub keep: usize,
    /// Archive URL template (contains `{version}`), when downloads are allowed.
    pub release_url: Option<String>,
}

/// Release verification keys: minisign (classical) and SLH-DSA (post-
/// quantum). Both signatures are required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKeys {
    /// Minisign public key, base64 key line.
    pub minisign: String,
    /// SLH-DSA-SHA2-128s public key.
    pub slh: [u8; 32],
}

impl ReleaseSettings {
    pub fn archive_url(&self) -> Option<String> {
        self.release_url
            .as_ref()
            .map(|template| template.replace("{version}", &self.version))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(String);

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl WebConfig {
    /// Validated `[web]` settings: fails closed on any missing or
    /// malformed key.
    pub fn release_settings(&self) -> Result<ReleaseSettings, ConfigError> {
        self.csp_connect_sources()?;
        let version = match self.version.trim() {
            "" => return Err(ConfigError::new("[web].version is required")),
            version => normalize_web_version(version)?,
        };

        let sha256 = match self.sha256.trim() {
            "" => None,
            pin if pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Some(pin.to_ascii_lowercase())
            }
            _ => {
                return Err(ConfigError::new(
                    "[web].sha256 must be 64 hexadecimal characters",
                ))
            }
        };

        let keys = self.verified_release_keys()?;

        if self.keep == 0 || self.keep > WEB_KEEP_MAX {
            return Err(ConfigError::new(format!(
                "[web].keep must be between 1 and {WEB_KEEP_MAX}"
            )));
        }

        let release_url = match self.release_url.trim() {
            "" => None,
            template => {
                validate_release_url_template(template)?;
                Some(template.to_owned())
            }
        };

        Ok(ReleaseSettings {
            version,
            sha256,
            keys,
            keep: self.keep,
            release_url,
        })
    }

    /// The configured release keys, validated.
    fn verified_release_keys(&self) -> Result<ReleaseKeys, ConfigError> {
        let minisign = normalize_minisign_public_key(&self.public_key)?;
        let slh = match self.slh_public_key.trim() {
            "" => {
                return Err(ConfigError::new(
                    "[web].slhPublicKey is required with source = \"release\" (qxp web release-keygen)",
                ))
            }
            text => crate::web::pqsig::parse_public_key(text)
                .map_err(|_| ConfigError::new("[web].slhPublicKey is not a valid SLH-DSA-SHA2-128s public key"))?,
        };
        Ok(ReleaseKeys { minisign, slh })
    }

    /// Validated `extraConnectSrc` entries, normalized as CSP host sources.
    pub fn csp_connect_sources(&self) -> Result<Vec<String>, ConfigError> {
        if self.extra_connect_src.len() > WEB_EXTRA_CONNECT_SRC_MAX {
            return Err(ConfigError::new(format!(
                "[web].extraConnectSrc accepts at most {WEB_EXTRA_CONNECT_SRC_MAX} entries"
            )));
        }
        self.extra_connect_src
            .iter()
            .map(|entry| normalize_csp_origin(entry))
            .collect()
    }

    pub fn checkout_path(&self, root: &Path) -> Result<PathBuf, ConfigError> {
        let relative = Path::new(&self.directory);
        if relative.as_os_str().is_empty() || relative.is_absolute() {
            return Err(ConfigError::new(
                "[web].directory must be a non-empty relative path",
            ));
        }

        let canonical_root = std::fs::canonicalize(root).map_err(|err| {
            ConfigError::new(format!("cannot resolve QXP_ROOT {}: {err}", root.display()))
        })?;
        let boundary = canonical_root.parent().ok_or_else(|| {
            ConfigError::new("QXP_ROOT has no parent available for web checkout validation")
        })?;
        let mut target = canonical_root.clone();
        for component in relative.components() {
            match component {
                Component::Normal(part) => target.push(part),
                Component::CurDir => {}
                Component::ParentDir => {
                    if !target.pop() {
                        return Err(ConfigError::new(
                            "[web].directory cannot traverse beyond the filesystem root",
                        ));
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(ConfigError::new("[web].directory must be a relative path"));
                }
            }
        }

        if !target.starts_with(boundary)
            || target == boundary
            || canonical_root.starts_with(&target)
        {
            return Err(ConfigError::new(
                "[web].directory may target QXP_ROOT or one of its siblings, but not a parent",
            ));
        }

        const PROTECTED: &[&str] = &[
            ".codex",
            ".dockerignore",
            ".git",
            ".gitattributes",
            ".github",
            ".gitignore",
            ".superpowers",
            "Cargo.lock",
            "Cargo.toml",
            "Dockerfile",
            "LICENSE",
            "README.md",
            "deploy",
            "docker-compose.yml",
            "docs",
            "explain",
            "files",
            "nginx.conf",
            "placeholder.xcf",
            "pm2.config.cjs",
            "rust",
            "scripts",
            "serve.public",
            "target",
            "update.sh",
        ];
        if let Ok(within_root) = target.strip_prefix(&canonical_root) {
            if let Some(Component::Normal(first)) = within_root.components().next() {
                let first = first.to_string_lossy();
                if PROTECTED.contains(&first.as_ref()) {
                    return Err(ConfigError::new(format!(
                        "[web].directory cannot target protected path {first}"
                    )));
                }
            }
        }

        let relative_target = target.strip_prefix(boundary).map_err(|_| {
            ConfigError::new("[web].directory escapes the allowed checkout boundary")
        })?;
        let mut current = boundary.to_path_buf();
        for component in relative_target.components() {
            current.push(component.as_os_str());
            match std::fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(ConfigError::new(format!(
                        "[web].directory crosses symlink {}",
                        current.display()
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(ConfigError::new(format!(
                        "cannot inspect web path {}: {err}",
                        current.display()
                    )));
                }
            }
        }

        Ok(target)
    }
}

fn normalize_web_version(raw: &str) -> Result<String, ConfigError> {
    crate::web::version::normalize(raw).ok_or_else(|| {
        ConfigError::new(
            "[web].version must look like MAJOR.MINOR.PATCH[-PRERELEASE] (optional leading v)",
        )
    })
}

/// Accepts the base64 key line or the two-line content of a minisign `.pub` file.
fn normalize_minisign_public_key(raw: &str) -> Result<String, ConfigError> {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let key = match lines.as_slice() {
        [key] => *key,
        [comment, key] if comment.starts_with("untrusted comment:") => *key,
        [] => {
            return Err(ConfigError::new(
                "[web].publicKey is required with source = \"release\"",
            ))
        }
        _ => {
            return Err(ConfigError::new(
                "[web].publicKey must be a minisign public key",
            ))
        }
    };
    minisign_verify::PublicKey::from_base64(key)
        .map_err(|_| ConfigError::new("[web].publicKey is not a valid minisign public key"))?;
    Ok(key.to_owned())
}

fn is_loopback_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    }
}

fn validate_release_url_template(template: &str) -> Result<(), ConfigError> {
    if template.len() > WEB_RELEASE_URL_MAX || !template.contains("{version}") {
        return Err(ConfigError::new(
            "[web].releaseUrl must be a URL template containing {version}",
        ));
    }
    let probe = template.replace("{version}", "0.0.0");
    let url = url::Url::parse(&probe)
        .map_err(|_| ConfigError::new("[web].releaseUrl is not a valid URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::new(
            "[web].releaseUrl must not embed credentials",
        ));
    }
    let host = url
        .host()
        .ok_or_else(|| ConfigError::new("[web].releaseUrl must have a host"))?;
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(&host) => Ok(()),
        _ => Err(ConfigError::new(
            "[web].releaseUrl must use https (http only for loopback hosts)",
        )),
    }
}

/// Normalizes one CSP `connect-src` origin: `scheme://host[:port]`, no
/// wildcard, path, query, credentials or CSP metacharacters.
fn normalize_csp_origin(raw: &str) -> Result<String, ConfigError> {
    let invalid = || {
        ConfigError::new(format!(
            "[web].extraConnectSrc entry {raw:?} must be an origin such as https://guichet.example.com"
        ))
    };
    let text = raw.trim();
    if text.is_empty()
        || text.len() > 255
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:/[]-".contains(&b))
    {
        return Err(invalid());
    }
    let url = url::Url::parse(text).map_err(|_| invalid())?;
    let host = url.host().ok_or_else(invalid)?;
    let scheme_ok = match url.scheme() {
        "https" | "wss" => true,
        "http" | "ws" => is_loopback_host(&host),
        _ => false,
    };
    if !scheme_ok
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(invalid());
    }
    let mut origin = format!("{}://{}", url.scheme(), host);
    if let Some(port) = url.port() {
        origin.push_str(&format!(":{port}"));
    }
    // Reject anything the URL parser silently rewrote (e.g. a trailing path).
    if origin != text.trim_end_matches('/').to_ascii_lowercase() {
        return Err(invalid());
    }
    Ok(origin)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    #[serde(default)]
    pub domain: String,
    #[serde(default, rename = "publicDomain")]
    pub public_domain: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            domain: String::new(),
            public_domain: String::new(),
            port: default_port(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default, rename = "latestVersion")]
    pub latest_version: Option<String>,
    #[serde(default = "default_public_dir", rename = "publicDir")]
    pub public_dir: String,
    #[serde(default = "default_webchat_index", rename = "webchatIndex")]
    pub webchat_index: String,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            latest_version: None,
            public_dir: default_public_dir(),
            webchat_index: default_webchat_index(),
        }
    }
}

fn default_port() -> u16 {
    4560
}

fn default_public_dir() -> String {
    "web/dist".to_owned()
}

fn default_webchat_index() -> String {
    "index.html".to_owned()
}

pub fn init_tracing() {
    let filter = log_filter(
        std::env::var("RUST_LOG").ok(),
        std::env::var("PRODUCTION").is_ok(),
    );
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

/// `RUST_LOG` wins; otherwise production logs at `warn` (M-3: stdout lands in
/// journald / PM2 files, keep it to failures) and development at `info`.
/// No log line carries an IP, a User-Agent or a session id.
fn log_filter(rust_log: Option<String>, production: bool) -> String {
    match rust_log.map(|value| value.trim().to_owned()) {
        Some(value) if !value.is_empty() => value,
        _ if production => "warn".to_owned(),
        _ => "info".to_owned(),
    }
}


pub fn project_root() -> PathBuf {
    if let Some(root) = std::env::var_os("QXP_ROOT") {
        let root = PathBuf::from(root);
        if !root.as_os_str().is_empty() {
            return root;
        }
    }
    // Development (`cargo run -p qxp-web`): the repository root.
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn resolve_project_path(path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        project_root().join(path)
    }
}

pub async fn load_config() -> Result<Config, ConfigError> {
    let env = if std::env::var("PRODUCTION").is_ok() {
        "prod"
    } else {
        "dev"
    };

    let default_path = resolve_project_path(format!("files/config.{}.toml", env));
    let custom_path = resolve_project_path("files/config.custom.toml");
    let example_path = resolve_project_path("files/config.example.toml");
    // Fallback chain: custom (gitignored) → config.{dev,prod}.toml →
    // config.example.toml (last resort, typical of Docker images shipping
    // only it).
    // Only the absence of all three files is a hard error.
    let (config_path, is_example_fallback) = if custom_path.exists() {
        (custom_path, false)
    } else if default_path.exists() {
        (default_path, false)
    } else {
        warn!(
            "Neither {} nor {}: falling back to {}",
            custom_path.display(),
            default_path.display(),
            example_path.display()
        );
        (example_path, true)
    };
    if is_example_fallback {
        warn!("Example configuration: set [web] and [qxp2] for production.");
    }

    match fs::read_to_string(&config_path).await {
        Ok(raw) => match toml::from_str::<Config>(&raw) {
            Ok(mut config) => {
                config.network.public_dir = resolve_project_path(&config.network.public_dir)
                    .to_string_lossy()
                    .into_owned();
                info!(
                    "Configuration: {} (root: {}, PRODUCTION: {})",
                    config_path.display(),
                    project_root().display(),
                    std::env::var("PRODUCTION").is_ok()
                );
                Ok(config)
            }
            Err(err) => Err(ConfigError::new(format!(
                "configuration {} unreadable: {err}",
                config_path.display()
            ))),
        },
        Err(err) => Err(ConfigError::new(format!(
            "configuration {} missing or unreadable: {err}",
            config_path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_root(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("lqxp-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temporary root");
        path
    }

    fn web_config(directory: &str) -> WebConfig {
        WebConfig {
            directory: directory.into(),
            ..WebConfig::default()
        }
    }

    #[test]
    fn log_filter_defaults_to_warn_in_production() {
        assert_eq!(log_filter(None, true), "warn");
        assert_eq!(log_filter(Some("  ".to_owned()), true), "warn");
        assert_eq!(log_filter(None, false), "info");
        assert_eq!(log_filter(Some("debug".to_owned()), true), "debug");
    }

    fn test_public_key() -> String {
        minisign::KeyPair::generate_unencrypted_keypair()
            .expect("generate key")
            .pk
            .to_base64()
    }

    fn release_config(public_key: &str) -> WebConfig {
        WebConfig {
            source: Some(WebSource::Release),
            version: "v1.21.0".into(),
            public_key: public_key.into(),
            slh_public_key: test_slh_public_key(),
            ..WebConfig::default()
        }
    }

    fn test_slh_public_key() -> String {
        use base64::Engine as _;
        let key = crate::web::pqsig::ReleaseSigningKey::generate().expect("generate key");
        base64::engine::general_purpose::STANDARD.encode(key.public_key())
    }

    #[test]
    fn shipped_configs_serve_a_release() {
        for file in ["config.example.toml", "config.dev.toml"] {
            let raw = std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../files").join(file),
            )
            .expect("read example config");
            let config: Config = toml::from_str(&raw).expect(file);
            assert_eq!(config.web.source, Some(WebSource::Release), "{file}");
        }
        // Unknown sections and keys are refused, not silently ignored.
        assert!(toml::from_str::<Config>("[other]\nkey = 1\n[web]\nsource = \"release\"\n").is_err());
        assert!(toml::from_str::<Config>("[web]\nunknown = true\n").is_err());
    }

    #[test]
    fn release_mode_settings_are_validated() {
        let key = test_public_key();
        let settings = release_config(&key).release_settings().expect("valid release config");
        assert_eq!(settings.version, "1.21.0");
        assert_eq!(settings.keep, 3);
        assert_eq!(settings.sha256, None);
        assert_eq!(settings.release_url, None);

        // The two-line `.pub` file content is accepted as well.
        let mut two_lines = release_config(&key);
        two_lines.public_key = format!("untrusted comment: minisign public key\n{key}\n");
        assert!(two_lines.release_settings().is_ok());

        let pin = "AB".repeat(32);
        let mut pinned = release_config(&key);
        pinned.sha256 = pin.clone();
        assert!(matches!(pinned.release_settings(), Ok(s) if s.sha256 == Some(pin.to_ascii_lowercase())));

        let mut url = release_config(&key);
        url.release_url = "https://releases.example/qxchat-web-{version}.tar".into();
        assert!(matches!(
            url.release_settings(),
            Ok(s) if s.archive_url().as_deref() == Some("https://releases.example/qxchat-web-1.21.0.tar")
        ));

        type Mutation = Box<dyn Fn(&mut WebConfig)>;
        let invalid: Vec<(&str, Mutation)> = vec![
            ("missing version", Box::new(|w| w.version = String::new())),
            ("bad version", Box::new(|w| w.version = "1.2.3/../x".into())),
            ("missing key", Box::new(|w| w.public_key = String::new())),
            ("bad key", Box::new(|w| w.public_key = "not-a-key".into())),
            ("missing post-quantum key", Box::new(|w| w.slh_public_key = String::new())),
            ("bad post-quantum key", Box::new(|w| w.slh_public_key = "AAAA".into())),
            ("short pin", Box::new(|w| w.sha256 = "abc".into())),
            ("non-hex pin", Box::new(|w| w.sha256 = "g".repeat(64))),
            ("keep zero", Box::new(|w| w.keep = 0)),
            ("keep huge", Box::new(|w| w.keep = WEB_KEEP_MAX + 1)),
            ("url without placeholder", Box::new(|w| w.release_url = "https://r.example/x.tar".into())),
            ("plain http url", Box::new(|w| w.release_url = "http://r.example/{version}.tar".into())),
            ("url credentials", Box::new(|w| w.release_url = "https://u:p@r.example/{version}.tar".into())),
            ("file url", Box::new(|w| w.release_url = "file:///tmp/{version}.tar".into())),
        ];
        for (label, mutate) in invalid {
            let mut web = release_config(&key);
            mutate(&mut web);
            assert!(web.release_settings().is_err(), "{label}");
        }
        let mut loopback = release_config(&key);
        loopback.release_url = "http://127.0.0.1:8080/{version}.tar".into();
        assert!(loopback.release_settings().is_ok());
    }

    #[test]
    fn extra_connect_src_accepts_only_plain_origins() {
        let mut web = WebConfig {
            extra_connect_src: vec![
                "https://guichet.qxp.example".into(),
                "wss://poste.qxp.example:8443/".into(),
                "http://localhost:4561".into(),
            ],
            ..WebConfig::default()
        };
        assert_eq!(
            web.csp_connect_sources().unwrap(),
            vec![
                "https://guichet.qxp.example",
                "wss://poste.qxp.example:8443",
                "http://localhost:4561",
            ]
        );
        for hostile in [
            "*",
            "https://*.qxp.example",
            "https:",
            "https://qxp.example/path",
            "https://qxp.example?x=1",
            "https://user@qxp.example",
            "https://qxp.example; script-src *",
            "https://qxp.example 'unsafe-inline'",
            "'self'",
            "javascript:alert(1)",
            "data:",
            "http://guichet.qxp.example",
            "ws://poste.qxp.example",
            "",
        ] {
            web.extra_connect_src = vec![hostile.into()];
            assert!(web.csp_connect_sources().is_err(), "{hostile}");
            assert!(web.release_settings().is_err(), "{hostile}");
        }
        web.extra_connect_src = vec!["https://a.example".into(); WEB_EXTRA_CONNECT_SRC_MAX + 1];
        assert!(web.csp_connect_sources().is_err());
    }

    #[test]
    fn checkout_path_allows_a_sibling_but_not_a_parent_or_absolute_path() {
        let workspace = temporary_root("checkout-paths");
        let root = workspace.join("lqxp");
        std::fs::create_dir(&root).expect("create project root");
        assert_eq!(
            web_config("web").checkout_path(&root).unwrap(),
            root.join("web")
        );
        assert_eq!(
            web_config("generated/web").checkout_path(&root).unwrap(),
            root.join("generated/web")
        );
        assert_eq!(
            web_config("../web").checkout_path(&root).unwrap(),
            workspace.join("web")
        );
        assert_eq!(
            web_config("../client/web").checkout_path(&root).unwrap(),
            workspace.join("client/web")
        );
        for unsafe_path in [
            ".",
            "..",
            "../lqxp",
            "../../web",
            "/tmp/web",
            ".git",
            "files/web",
            "rust/web",
            "target/web",
            "docs/web",
            "deploy/web",
            "scripts/web",
            ".github/web",
            "Cargo.toml",
            "README.md",
            "Dockerfile",
            "update.sh",
        ] {
            assert!(
                web_config(unsafe_path).checkout_path(&root).is_err(),
                "{unsafe_path}"
            );
        }
        std::fs::remove_dir_all(workspace).expect("remove temporary workspace");
    }

    #[cfg(unix)]
    #[test]
    fn checkout_path_rejects_existing_symlink_components() {
        let workspace = temporary_root("checkout-symlink");
        let root = workspace.join("lqxp");
        std::fs::create_dir(&root).expect("create project root");
        let outside = temporary_root("checkout-outside");
        std::os::unix::fs::symlink(&outside, root.join("link")).expect("create symlink");
        std::os::unix::fs::symlink(&outside, workspace.join("sibling-link"))
            .expect("create sibling symlink");

        assert!(web_config("link/web").checkout_path(&root).is_err());
        assert!(web_config("../sibling-link/web")
            .checkout_path(&root)
            .is_err());

        std::fs::remove_dir_all(workspace).expect("remove temporary workspace");
        std::fs::remove_dir_all(outside).expect("remove outside root");
    }
}

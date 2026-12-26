//! HTTP serving of the web client under `/app/*`.
//!
//! * Release: only files of the in-memory bundle are served; a miss
//!   is a plain 404, except extension-less navigation paths outside the
//!   bundle's directories, which get `index.html` (SPA fallback).
//! * `Cache-Control: immutable` for hashed `assets/*`, `no-cache` elsewhere;
//!   strong ETags (file digest, manifest digest for the index) with 304s;
//!   precompressed `.br`/`.gz` variants negotiated on `Accept-Encoding`
//!   (`Vary: Accept-Encoding`); single byte ranges (206/416) on the identity
//!   representation.
//! * Security headers on every `/app/*` response (see [`security_headers`]).

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    body::Body,
    extract::{Path as AxumPath, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Router,
};
use bytes::Bytes;
use serde::Serialize;
use tower_http::cors::{Any, CorsLayer};

use crate::config::{Config, ConfigError};

use super::{
    bundle::{content_type_for, is_hashed_asset, Asset, Bundle, Variant},
    manifest::{sha256_hex, validate_path, Encoding, MAX_FILE_BYTES},
    runtime_config::{self, forwarded_proto, public_origin},
};

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const REVALIDATE: &str = "no-cache";
const NO_STORE: &str = "no-store";

/// Script policy: same-origin files only. `'wasm-unsafe-eval'` allows
/// compiling WebAssembly (the shared `qxp-core` will ship as WASM); it does
/// not allow `eval()`/`new Function()` nor inline scripts.
const CSP_BASE: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; font-src 'self'; \
worker-src 'self'; manifest-src 'self'; frame-src 'none'; object-src 'none'; \
base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
/// Trusted Types are observed first (report-only) before being enforced.
const CSP_REPORT_ONLY: &str = "require-trusted-types-for 'script'";
/// Calls need microphone, camera and screen capture; everything else is off.
const PERMISSIONS_POLICY: &str = "accelerometer=(), autoplay=(self), bluetooth=(), \
camera=(self), clipboard-read=(), clipboard-write=(self), display-capture=(self), \
encrypted-media=(), fullscreen=(self), gamepad=(), geolocation=(), gyroscope=(), hid=(), \
idle-detection=(), local-fonts=(), magnetometer=(), microphone=(self), midi=(), payment=(), \
picture-in-picture=(self), publickey-credentials-get=(), screen-wake-lock=(), serial=(), \
usb=(), web-share=(), window-management=(), xr-spatial-tracking=()";
const HSTS: &str = "max-age=31536000; includeSubDomains";

/// What `/app/*` serves.
#[derive(Debug)]
pub enum WebContent {
    /// Verified release, held in memory.
    Bundle(Arc<Bundle>),
    /// Development: files read from `root` on each request.
    Directory { root: PathBuf, index: String },
}

#[derive(Debug)]
pub struct WebState {
    content: WebContent,
    config: Config,
    extra_connect_src: Vec<String>,
    qxp2: Option<super::qxp2::Qxp2Public>,
}

impl WebState {
    pub fn new(config: Config, content: WebContent) -> Result<Self, ConfigError> {
        let mut extra_connect_src = config.web.csp_connect_sources()?;
        let mut qxp2 = super::qxp2::load(config.qxp2.client_config_path().as_deref())?;
        if let Some(signed) = super::qxp2::load_signed(config.qxp2.signed_config_path().as_deref())? {
            let section = qxp2
                .as_mut()
                .ok_or_else(|| ConfigError::new("[qxp2].signedConfig needs [qxp2].clientConfig"))?;
            section.signed_config = Some(signed);
        }
        if let Some(section) = &qxp2 {
            for origin in section.connect_sources() {
                if !extra_connect_src.contains(&origin) {
                    extra_connect_src.push(origin);
                }
            }
        }
        Ok(Self {
            content,
            config,
            extra_connect_src,
            qxp2,
        })
    }

    /// The configuration this state was built from.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }
}

pub type SharedWebState = Arc<WebState>;

pub fn router(state: SharedWebState) -> Router {
    Router::new()
        .route("/app", get(redirect_to_app))
        .route("/app/", get(index_handler))
        .route("/app/runtime-config.json", get(runtime_config_json))
        .route("/app/.well-known/qxchat-web.json", get(transparency))
        .route("/app/{*path}", get(app_path))
        .layer(middleware::from_fn_with_state(state.clone(), security_headers))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([Method::GET, Method::HEAD]),
        )
        .with_state(state)
}

pub fn content_security_policy(extra: &[String]) -> String {
    // `blob:` lets the app fetch its own object URLs (previews, waveforms);
    // the qxp.2 planes (`[qxp2]`, WebSocket and HTTPS origins) and
    // `[web].extraConnectSrc` are listed explicitly.
    let mut connect = String::from("'self' blob:");
    for source in extra {
        connect.push(' ');
        connect.push_str(source);
    }
    format!("{CSP_BASE}; connect-src {connect}")
}

/// Adds the security headers to every response of the `/app/*` routes.
async fn security_headers(
    State(state): State<SharedWebState>,
    request: Request,
    next: Next,
) -> Response {
    let https = forwarded_proto(request.headers()).as_deref() == Some("https");
    let mut response = next.run(request).await;
    let csp = content_security_policy(&state.extra_connect_src);
    let csp = HeaderValue::from_str(&csp).unwrap_or_else(|_| {
        // Unreachable with validated inputs; never serve without a policy.
        HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
    });
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    headers.insert(
        header::CONTENT_SECURITY_POLICY_REPORT_ONLY,
        HeaderValue::from_static(CSP_REPORT_ONLY),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY),
    );
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if state.config.web.hsts && https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS),
        );
    }
    response
}

/// The client is built with a relative or `/app/` base: without the slash,
/// relative assets would resolve under `/` and the app would stay blank.
async fn redirect_to_app() -> Redirect {
    Redirect::permanent("/app/")
}

async fn index_handler(State(state): State<SharedWebState>, headers: HeaderMap) -> Response {
    match &state.content {
        WebContent::Bundle(bundle) => match bundle.index() {
            Some(index) => respond(&headers, index, true),
            None => not_found(),
        },
        WebContent::Directory { root, index } => match load_from_dir(root, index).await {
            Some(asset) => respond(&headers, &asset, true),
            None => not_found(),
        },
    }
}

async fn app_path(
    State(state): State<SharedWebState>,
    AxumPath(path): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    match &state.content {
        WebContent::Bundle(bundle) => {
            if let Some(asset) = bundle.get(&path) {
                return respond(&headers, asset, path == bundle.index_path());
            }
            if is_navigation_path(&path, |dir| bundle.is_top_level_dir(dir)) {
                if let Some(index) = bundle.index() {
                    return respond(&headers, index, true);
                }
            }
            not_found()
        }
        WebContent::Directory { root, index } => {
            if let Some(asset) = load_from_dir(root, &path).await {
                return respond(&headers, &asset, path == *index);
            }
            let first = path.split('/').next().unwrap_or("").to_owned();
            let first_is_dir = !first.is_empty()
                && tokio::fs::metadata(root.join(&first))
                    .await
                    .map(|metadata| metadata.is_dir())
                    .unwrap_or(false);
            if is_navigation_path(&path, |dir| first_is_dir && dir == first) {
                if let Some(asset) = load_from_dir(root, index).await {
                    return respond(&headers, &asset, true);
                }
            }
            not_found()
        }
    }
}

/// SPA fallback rule: a syntactically valid path whose last segment has no
/// extension and whose first segment is not a bundle directory. A missing
/// `assets/x.js` (or `assets/x`) is a 404, never the index.
pub fn is_navigation_path(path: &str, is_bundle_dir: impl Fn(&str) -> bool) -> bool {
    if validate_path(path).is_err() {
        return false;
    }
    let first = path.split('/').next().unwrap_or("");
    let last = path.rsplit('/').next().unwrap_or("");
    !last.contains('.') && !(path.contains('/') && is_bundle_dir(first)) && !is_bundle_dir(path)
}

async fn runtime_config_json(State(state): State<SharedWebState>, headers: HeaderMap) -> Response {
    let origin = public_origin(&headers, &state.config.api.public_domain);
    let body = runtime_config::build(&state.config, origin.as_deref(), state.qxp2.clone());
    match serde_json::to_vec(&body) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, NO_STORE)
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Transparency<'a> {
    version: &'a str,
    manifest_sha256: Option<&'a str>,
    archive_sha256: Option<&'a str>,
    source: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_version: Option<&'a str>,
}

async fn transparency(State(state): State<SharedWebState>) -> Response {
    let body = match &state.content {
        WebContent::Bundle(bundle) => Transparency {
            version: &bundle.info.version,
            manifest_sha256: Some(&bundle.info.manifest_sha256),
            archive_sha256: bundle.info.archive_sha256.as_deref(),
            source: bundle.info.source,
            min_version: bundle.info.min_version.as_deref(),
        },
        WebContent::Directory { .. } => Transparency {
            version: "development",
            manifest_sha256: None,
            archive_sha256: None,
            source: "development",
            min_version: None,
        },
    };
    match serde_json::to_vec(&body) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, REVALIDATE)
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn not_found() -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, NO_STORE)
        .body(Body::from("Not Found"))
        .unwrap_or_else(|_| StatusCode::NOT_FOUND.into_response())
}

/// Reads one file of a development directory, refusing anything that
/// resolves outside `root` (symlinks included), source maps and the
/// server-generated runtime config.
async fn load_from_dir(root: &Path, relative: &str) -> Option<Arc<Asset>> {
    if validate_path(relative).is_err()
        || relative.ends_with(".map")
        || relative.starts_with("runtime-config.")
    {
        return None;
    }
    let root = root.to_path_buf();
    let relative = relative.to_owned();
    tokio::task::spawn_blocking(move || {
        let canonical_root = root.canonicalize().ok()?;
        let read = |path: &Path| -> Option<Vec<u8>> {
            let full = path.canonicalize().ok()?;
            if !full.starts_with(&canonical_root) {
                return None;
            }
            let metadata = std::fs::metadata(&full).ok()?;
            if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
                return None;
            }
            std::fs::read(&full).ok()
        };
        let body = read(&canonical_root.join(&relative))?;
        let sha = sha256_hex(&body);
        let variant = |encoding: Encoding| {
            read(&canonical_root.join(format!("{relative}{}", encoding.suffix()))).map(|bytes| {
                Variant {
                    etag: format!("\"{sha}{}\"", encoding.suffix()),
                    body: Bytes::from(bytes),
                }
            })
        };
        Some(Arc::new(Asset {
            content_type: content_type_for(&relative),
            immutable: is_hashed_asset(&relative),
            etag: format!("\"{sha}\""),
            brotli: variant(Encoding::Brotli),
            gzip: variant(Encoding::Gzip),
            body: Bytes::from(body),
        }))
    })
    .await
    .ok()
    .flatten()
}

/// Quality value of `token` in an `Accept-Encoding` header (0 = refused).
fn encoding_quality(header: &str, token: &str) -> f32 {
    let mut wildcard = None;
    for element in header.split(',') {
        let mut parts = element.split(';');
        let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut quality = 1.0f32;
        for parameter in parts {
            if let Some((name, value)) = parameter.split_once('=') {
                if name.trim().eq_ignore_ascii_case("q") {
                    quality = parse_quality(value.trim());
                }
            }
        }
        if coding == token || (token == "gzip" && coding == "x-gzip") {
            return quality;
        }
        if coding == "*" {
            wildcard = Some(quality);
        }
    }
    wildcard.unwrap_or(0.0)
}

fn parse_quality(value: &str) -> f32 {
    let valid = !value.is_empty()
        && value.len() <= 5
        && value.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    match value.parse::<f32>() {
        Ok(q) if valid && (0.0..=1.0).contains(&q) => q,
        _ => 0.0,
    }
}

/// Picks the representation for this request: the best-rated precompressed
/// variant the client accepts, else identity.
fn select_representation<'a>(
    request: &HeaderMap,
    asset: &'a Asset,
) -> (&'a Bytes, &'a str, Option<Encoding>) {
    let accept = request
        .get(header::ACCEPT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let mut best: Option<(f32, Encoding, &Variant)> = None;
    for encoding in [Encoding::Brotli, Encoding::Gzip] {
        let Some(variant) = asset.variant(encoding) else {
            continue;
        };
        let quality = encoding_quality(accept, encoding.token());
        if quality > 0.0 && best.is_none_or(|(current, _, _)| quality > current) {
            best = Some((quality, encoding, variant));
        }
    }
    match best {
        Some((_, encoding, variant)) => (&variant.body, &variant.etag, Some(encoding)),
        None => (&asset.body, &asset.etag, None),
    }
}

/// `If-None-Match` uses the weak comparison; `*` matches any representation.
fn none_match(request: &HeaderMap, etag: &str) -> bool {
    request
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|candidate| candidate == "*" || candidate.trim_start_matches("W/") == etag)
}

#[derive(Debug, PartialEq, Eq)]
pub enum RangeOutcome {
    /// Ignore the header and send the full representation.
    Full,
    /// Inclusive byte range.
    Partial(u64, u64),
    Unsatisfiable,
}

fn digits(value: &str) -> Option<u64> {
    if value.is_empty() || value.len() > 19 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Single `bytes=` range; multiple or malformed ranges are ignored.
pub fn parse_range(value: &str, length: u64) -> RangeOutcome {
    let Some(spec) = value.trim().strip_prefix("bytes=") else {
        return RangeOutcome::Full;
    };
    if spec.contains(',') {
        return RangeOutcome::Full;
    }
    let Some((first, last)) = spec.trim().split_once('-') else {
        return RangeOutcome::Full;
    };
    match (first.trim(), last.trim()) {
        ("", "") => RangeOutcome::Full,
        ("", suffix) => match digits(suffix) {
            None => RangeOutcome::Full,
            Some(0) => RangeOutcome::Unsatisfiable,
            Some(_) if length == 0 => RangeOutcome::Unsatisfiable,
            Some(suffix) => RangeOutcome::Partial(length.saturating_sub(suffix), length - 1),
        },
        (start, "") => match digits(start) {
            None => RangeOutcome::Full,
            Some(start) if start >= length => RangeOutcome::Unsatisfiable,
            Some(start) => RangeOutcome::Partial(start, length - 1),
        },
        (start, end) => match (digits(start), digits(end)) {
            (Some(start), Some(end)) if end >= start => {
                if start >= length {
                    RangeOutcome::Unsatisfiable
                } else {
                    RangeOutcome::Partial(start, end.min(length - 1))
                }
            }
            _ => RangeOutcome::Full,
        },
    }
}

fn respond(request: &HeaderMap, asset: &Asset, is_index: bool) -> Response {
    let cache_control = if !is_index && asset.immutable {
        IMMUTABLE
    } else {
        REVALIDATE
    };
    let has_variants = asset.brotli.is_some() || asset.gzip.is_some();
    let range = request
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok());
    // Ranges apply to the identity representation only.
    let (body, etag, encoding) = if range.is_some() {
        (&asset.body, asset.etag.as_str(), None)
    } else {
        select_representation(request, asset)
    };

    let mut builder = Response::builder()
        .header(header::ETAG, etag)
        .header(header::CACHE_CONTROL, cache_control);
    if has_variants {
        builder = builder.header(header::VARY, "Accept-Encoding");
    }
    if none_match(request, etag) {
        return builder
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    builder = builder
        .header(header::CONTENT_TYPE, asset.content_type.as_str())
        .header(header::ACCEPT_RANGES, "bytes");
    if let Some(encoding) = encoding {
        builder = builder.header(header::CONTENT_ENCODING, encoding.token());
    }

    let length = body.len() as u64;
    // `If-Range` must carry the current strong validator, else send it all.
    let if_range_ok = request
        .get(header::IF_RANGE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim() == etag)
        .unwrap_or(true);
    if let (Some(range), true) = (range, if_range_ok) {
        match parse_range(range, length) {
            RangeOutcome::Partial(start, end) => {
                let slice = body.slice(start as usize..=end as usize);
                return builder
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{length}"))
                    .header(header::CONTENT_LENGTH, slice.len())
                    .body(Body::from(slice))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            RangeOutcome::Unsatisfiable => {
                return builder
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{length}"))
                    .header(header::CONTENT_LENGTH, 0)
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            RangeOutcome::Full => {}
        }
    }
    builder
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, length)
        .body(Body::from(body.clone()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parsing() {
        assert_eq!(parse_range("bytes=0-0", 10), RangeOutcome::Partial(0, 0));
        assert_eq!(parse_range("bytes=2-", 10), RangeOutcome::Partial(2, 9));
        assert_eq!(parse_range("bytes=-3", 10), RangeOutcome::Partial(7, 9));
        assert_eq!(parse_range("bytes=-30", 10), RangeOutcome::Partial(0, 9));
        assert_eq!(parse_range("bytes=5-100", 10), RangeOutcome::Partial(5, 9));
        assert_eq!(parse_range("bytes=10-", 10), RangeOutcome::Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 10), RangeOutcome::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-", 0), RangeOutcome::Unsatisfiable);
        assert_eq!(parse_range("bytes=5-1", 10), RangeOutcome::Full);
        assert_eq!(parse_range("bytes=0-1,3-4", 10), RangeOutcome::Full);
        assert_eq!(parse_range("items=0-1", 10), RangeOutcome::Full);
        assert_eq!(parse_range("bytes=+1-2", 10), RangeOutcome::Full);
        assert_eq!(
            parse_range("bytes=0-99999999999999999999999", 10),
            RangeOutcome::Full
        );
    }

    #[test]
    fn accept_encoding_quality() {
        assert_eq!(encoding_quality("gzip, deflate, br", "br"), 1.0);
        assert_eq!(encoding_quality("br;q=0, gzip", "br"), 0.0);
        assert_eq!(encoding_quality("*;q=0.5", "gzip"), 0.5);
        assert_eq!(encoding_quality("identity", "gzip"), 0.0);
        assert_eq!(encoding_quality("x-gzip", "gzip"), 1.0);
        assert_eq!(encoding_quality("br;q=abc", "br"), 0.0);
        assert_eq!(encoding_quality("BR;Q=0.9", "br"), 0.9);
    }

    #[test]
    fn navigation_paths() {
        let dirs = |dir: &str| dir == "assets" || dir == "fonts";
        assert!(is_navigation_path("settings", dirs));
        assert!(is_navigation_path("chat/room-1", dirs));
        assert!(!is_navigation_path("assets/missing", dirs));
        assert!(!is_navigation_path("assets", dirs));
        assert!(!is_navigation_path("missing.js", dirs));
        assert!(!is_navigation_path("chat/x.png", dirs));
        assert!(!is_navigation_path("../etc", dirs));
        assert!(!is_navigation_path(".well-known/x", dirs));
    }

    #[test]
    fn csp_has_no_inline_or_eval_for_scripts() {
        let csp = content_security_policy(&[
            "wss://planes.qxp.example".to_owned(),
            "https://guichet.qxp.example".to_owned(),
        ]);
        let script = csp
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("script-src"))
            .unwrap();
        assert_eq!(script, "script-src 'self' 'wasm-unsafe-eval'");
        assert!(!csp.contains("'unsafe-inline'") && !csp.contains("'unsafe-eval'"));
        assert!(!csp.contains('*'));
        assert!(csp.contains("connect-src 'self' blob: wss://planes.qxp.example https://guichet.qxp.example"));
    }
}

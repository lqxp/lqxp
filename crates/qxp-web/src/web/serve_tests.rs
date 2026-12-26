//! HTTP tests: the real Axum router on 127.0.0.1:0, a real HTTP client.

use std::sync::Arc;

use reqwest::{redirect::Policy, StatusCode};

use crate::config::Config;

use super::{
    bundle::Bundle,
    manifest::sha256_hex,
    release::{install_blocking, Expectation},
    serve::{self, WebContent, WebState},
    test_support::{gzip, Signer, Site, TempDir, APP_CSS, APP_JS, EMOJI, WALLPAPER},
};

struct Served {
    base: String,
    client: reqwest::Client,
    site: Site,
    archive_sha256: String,
    manifest_sha256: String,
    _dir: TempDir,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Served {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn get(&self, path: &str, headers: &[(&str, &str)]) -> reqwest::Response {
        let mut request = self.client.get(self.url(path));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().await.expect("request")
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_gzip()
        .redirect(Policy::none())
        .build()
        .unwrap()
}

fn test_config() -> Config {
    let mut config = Config::default();
    config.web.extra_connect_src = vec![
        "https://guichet.qxp.example".to_owned(),
        "wss://poste.qxp.example:8443".to_owned(),
    ];
    config.api.public_domain = "qxp.example".to_owned();
    config.network.latest_version = Some("1.21.0".to_owned());
    config
}

fn release_bundle(dir: &TempDir, site: &Site) -> (Bundle, String) {
    let signer = Signer::new();
    let archive = site.archive();
    let (report, bundle) = install_blocking(
        &dir.path().join("releases"),
        &archive,
        &signer.sign(&archive),
        &signer.keys,
        &Expectation::default(),
    )
    .expect("install fixture");
    (bundle, report.manifest_sha256)
}

async fn spawn(router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service(),
        )
        .await
        .ok();
    });
    (base, task)
}

async fn serve_release() -> Served {
    let dir = TempDir::new("serve-release");
    let site = Site::new("1.21.0");
    let (bundle, manifest_sha256) = release_bundle(&dir, &site);
    let archive_sha256 = bundle.info.archive_sha256.clone().unwrap();
    let state = Arc::new(
        WebState::new(test_config(), WebContent::Bundle(Arc::new(bundle))).unwrap(),
    );
    let (base, task) = spawn(serve::router(state)).await;
    Served {
        base,
        client: client(),
        site,
        archive_sha256,
        manifest_sha256,
        _dir: dir,
        task,
    }
}

/// `GET` with the request target written byte for byte, returning the status.
async fn raw_get(base: &str, target: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let address = base.trim_start_matches("http://");
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!("GET {target} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response);
    text.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

fn header<'a>(response: &'a reqwest::Response, name: &str) -> &'a str {
    response
        .headers()
        .get(name)
        .map(|value| value.to_str().unwrap())
        .unwrap_or("")
}

#[tokio::test]
async fn only_manifest_paths_are_served() {
    let served = serve_release().await;

    let index = served.get("/app/", &[]).await;
    assert_eq!(index.status(), StatusCode::OK);
    assert_eq!(header(&index, "content-type"), "text/html; charset=utf-8");
    assert_eq!(header(&index, "cache-control"), "no-cache");
    assert_eq!(header(&index, "etag"), format!("\"{}\"", served.manifest_sha256));
    let index_body = index.bytes().await.unwrap();
    assert_eq!(index_body.as_ref(), served.site.files["index.html"].bytes.as_slice());

    let js = served.get(&format!("/app/{APP_JS}"), &[]).await;
    assert_eq!(js.status(), StatusCode::OK);
    assert_eq!(header(&js, "content-type"), "text/javascript; charset=utf-8");
    assert_eq!(header(&js, "cache-control"), "public, max-age=31536000, immutable");
    assert_eq!(header(&js, "vary"), "Accept-Encoding");
    let expected_etag = format!("\"{}\"", sha256_hex(&served.site.files[APP_JS].bytes));
    assert_eq!(header(&js, "etag"), expected_etag);

    let css = served.get(&format!("/app/{APP_CSS}"), &[]).await;
    assert_eq!(header(&css, "content-type"), "text/css; charset=utf-8");
    // Non-hashed files are revalidated.
    let wallpaper = served.get(&format!("/app/{WALLPAPER}"), &[]).await;
    assert_eq!(header(&wallpaper, "cache-control"), "no-cache");
    assert_eq!(header(&wallpaper, "content-type"), "image/jpeg");
    let emoji = served.get(&format!("/app/{EMOJI}"), &[]).await;
    assert_eq!(header(&emoji, "content-type"), "image/svg+xml");

    for missing in [
        "/app/nope.js",
        "/app/assets/app-00000000.js",
        "/app/assets/missing",
        "/app/assets",
        "/app/twemoji/svg/0000.svg",
        "/app/manifest.json",
        "/app/assets/app-Ab12Cd34.js.map",
        "/app/assets/app-Ab12Cd34.js.br",
        "/app/assets/app-Ab12Cd34.js.gz",
        "/app/runtime-config.js",
        "/app/.well-known/other.json",
        "/index.html",
        "/assets/app-Ab12Cd34.js",
    ] {
        let response = served.get(missing, &[]).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{missing}");
        assert_ne!(header(&response, "content-type"), "text/html; charset=utf-8", "{missing}");
    }

    // Encoded traversal, sent verbatim (an HTTP client would normalize it).
    for raw in [
        "/app/assets/%2e%2e/index.html",
        "/app/%2e%2e/%2e%2e/Cargo.toml",
        "/app/..%2f..%2fCargo.toml",
        "/app/assets/..%5c..%5cindex.html",
        "/app/assets/%00.js",
        "/app//assets/app-Ab12Cd34.js",
        "/app/assets/./app-Ab12Cd34.js",
    ] {
        assert_eq!(raw_get(&served.base, raw).await, 404, "{raw}");
    }

    // SPA fallback: extension-less navigation paths only.
    for route in ["/app/settings", "/app/chat/room-1"] {
        let response = served.get(route, &[]).await;
        assert_eq!(response.status(), StatusCode::OK, "{route}");
        assert_eq!(header(&response, "cache-control"), "no-cache");
        assert_eq!(response.bytes().await.unwrap(), index_body);
    }

    let redirect = served.get("/app", &[]).await;
    assert_eq!(redirect.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(header(&redirect, "location"), "/app/");

    let post = served.client.post(served.url("/app/")).send().await.unwrap();
    assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);

    let head = served
        .client
        .head(served.url(&format!("/app/{WALLPAPER}")))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(header(&head, "content-length"), "4096");
    assert!(head.bytes().await.unwrap().is_empty());
}

#[tokio::test]
async fn security_headers_on_every_app_response() {
    let served = serve_release().await;
    for path in [
        "/app/",
        &format!("/app/{APP_JS}"),
        "/app/missing.js",
        "/app/runtime-config.json",
        "/app/.well-known/qxchat-web.json",
    ] {
        let response = served.get(path, &[("host", "qxp.example")]).await;
        let csp = header(&response, "content-security-policy");
        assert_eq!(
            csp,
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
             img-src 'self' blob: data:; media-src 'self' blob:; font-src 'self'; \
             worker-src 'self'; manifest-src 'self'; frame-src 'none'; object-src 'none'; \
             base-uri 'none'; frame-ancestors 'none'; form-action 'none'; \
             connect-src 'self' blob: https://guichet.qxp.example \
             wss://poste.qxp.example:8443",
            "{path}"
        );
        assert_eq!(
            header(&response, "content-security-policy-report-only"),
            "require-trusted-types-for 'script'"
        );
        assert_eq!(header(&response, "cross-origin-opener-policy"), "same-origin");
        assert_eq!(header(&response, "cross-origin-resource-policy"), "same-origin");
        assert_eq!(header(&response, "referrer-policy"), "no-referrer");
        assert_eq!(header(&response, "x-content-type-options"), "nosniff");
        assert_eq!(header(&response, "x-frame-options"), "DENY");
        let permissions = header(&response, "permissions-policy");
        for allowed in ["microphone=(self)", "camera=(self)", "display-capture=(self)"] {
            assert!(permissions.contains(allowed), "{permissions}");
        }
        for denied in ["geolocation=()", "usb=()", "payment=()"] {
            assert!(permissions.contains(denied), "{permissions}");
        }
        // Plain HTTP: no HSTS.
        assert_eq!(header(&response, "strict-transport-security"), "");
    }

    let https = served
        .get("/app/", &[("host", "qxp.example"), ("x-forwarded-proto", "https")])
        .await;
    assert_eq!(
        header(&https, "strict-transport-security"),
        "max-age=31536000; includeSubDomains"
    );

    // A hostile Host header cannot inject CSP sources or directives.
    let hostile = served
        .get("/app/", &[("host", "evil.example; script-src *")])
        .await;
    let csp = header(&hostile, "content-security-policy");
    assert!(!csp.contains("evil"), "{csp}");
    assert!(!csp.contains('*'), "{csp}");
    assert!(csp.contains("connect-src 'self' blob: https://guichet.qxp.example"), "{csp}");
}

#[tokio::test]
async fn validators_and_encoding_negotiation() {
    let served = serve_release().await;
    let js_path = format!("/app/{APP_JS}");
    let original = &served.site.files[APP_JS].bytes;
    let identity_etag = format!("\"{}\"", sha256_hex(original));

    let not_modified = served.get(&js_path, &[("if-none-match", &identity_etag)]).await;
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(header(&not_modified, "etag"), identity_etag);
    assert_eq!(header(&not_modified, "cache-control"), "public, max-age=31536000, immutable");
    assert!(not_modified.bytes().await.unwrap().is_empty());
    let weak = served
        .get(&js_path, &[("if-none-match", &format!("\"x\", W/{identity_etag}"))])
        .await;
    assert_eq!(weak.status(), StatusCode::NOT_MODIFIED);
    let stale = served.get(&js_path, &[("if-none-match", "\"deadbeef\"")]).await;
    assert_eq!(stale.status(), StatusCode::OK);

    let brotli = served.get(&js_path, &[("accept-encoding", "gzip, deflate, br")]).await;
    assert_eq!(header(&brotli, "content-encoding"), "br");
    assert_eq!(header(&brotli, "vary"), "Accept-Encoding");
    let brotli_etag = header(&brotli, "etag").to_owned();
    assert_ne!(brotli_etag, identity_etag);
    assert_eq!(
        brotli.bytes().await.unwrap().as_ref(),
        served.site.files[&format!("{APP_JS}.br")].bytes.as_slice()
    );

    let gzipped = served.get(&js_path, &[("accept-encoding", "br;q=0, gzip")]).await;
    assert_eq!(header(&gzipped, "content-encoding"), "gzip");
    let body = gzipped.bytes().await.unwrap();
    assert_eq!(body.as_ref(), gzip(original).as_slice());
    let mut decoded = Vec::new();
    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(body.as_ref()), &mut decoded).unwrap();
    assert_eq!(&decoded, original);

    let identity = served.get(&js_path, &[("accept-encoding", "identity")]).await;
    assert_eq!(header(&identity, "content-encoding"), "");
    assert_eq!(identity.bytes().await.unwrap().as_ref(), original.as_slice());

    // A validator of one encoding never revalidates another one.
    let cross = served
        .get(&js_path, &[("accept-encoding", "br"), ("if-none-match", &identity_etag)])
        .await;
    assert_eq!(cross.status(), StatusCode::OK);
    assert_eq!(header(&cross, "content-encoding"), "br");
    let same = served
        .get(&js_path, &[("accept-encoding", "br"), ("if-none-match", &brotli_etag)])
        .await;
    assert_eq!(same.status(), StatusCode::NOT_MODIFIED);

    // The index revalidates on the manifest digest.
    let index = served
        .get("/app/", &[("if-none-match", &format!("\"{}\"", served.manifest_sha256))])
        .await;
    assert_eq!(index.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn byte_ranges() {
    let served = serve_release().await;
    let path = format!("/app/{WALLPAPER}");
    let full = &served.site.files[WALLPAPER].bytes;
    let length = full.len();

    let first = served.get(&path, &[("range", "bytes=0-9")]).await;
    assert_eq!(first.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&first, "content-range"), format!("bytes 0-9/{length}"));
    assert_eq!(header(&first, "accept-ranges"), "bytes");
    assert_eq!(first.bytes().await.unwrap().as_ref(), &full[..10]);

    let suffix = served.get(&path, &[("range", "bytes=-5")]).await;
    assert_eq!(suffix.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(suffix.bytes().await.unwrap().as_ref(), &full[length - 5..]);

    let open = served.get(&path, &[("range", "bytes=4000-")]).await;
    assert_eq!(header(&open, "content-range"), format!("bytes 4000-{}/{length}", length - 1));

    let unsatisfiable = served.get(&path, &[("range", &format!("bytes={length}-"))]).await;
    assert_eq!(unsatisfiable.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(header(&unsatisfiable, "content-range"), format!("bytes */{length}"));

    for ignored in ["bytes=0-1,5-6", "bytes=9-3", "lines=1-2", "bytes=abc"] {
        let response = served.get(&path, &[("range", ignored)]).await;
        assert_eq!(response.status(), StatusCode::OK, "{ignored}");
        assert_eq!(response.bytes().await.unwrap().len(), length, "{ignored}");
    }

    // Ranges always address the identity representation.
    let js = served
        .get(&format!("/app/{APP_JS}"), &[("range", "bytes=0-6"), ("accept-encoding", "br")])
        .await;
    assert_eq!(js.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&js, "content-encoding"), "");
    assert_eq!(js.bytes().await.unwrap().as_ref(), &served.site.files[APP_JS].bytes[..7]);

    // If-Range with a stale validator: full representation.
    let etag = format!("\"{}\"", sha256_hex(full));
    let stale = served
        .get(&path, &[("range", "bytes=0-9"), ("if-range", "\"other\"")])
        .await;
    assert_eq!(stale.status(), StatusCode::OK);
    let fresh = served.get(&path, &[("range", "bytes=0-9"), ("if-range", &etag)]).await;
    assert_eq!(fresh.status(), StatusCode::PARTIAL_CONTENT);
}

#[tokio::test]
async fn runtime_config_and_transparency_documents() {
    let served = serve_release().await;
    let response = served
        .get(
            "/app/runtime-config.json",
            &[("host", "chat.qxp.example"), ("x-forwarded-proto", "https")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, "content-type"), "application/json");
    assert_eq!(header(&response, "cache-control"), "no-store");
    let text = response.text().await.unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "schema": 1,
            "serverOrigin": "https://chat.qxp.example",
            "latestVersion": "1.21.0"
        })
    );

    let transparency = served.get("/app/.well-known/qxchat-web.json", &[]).await;
    assert_eq!(transparency.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&transparency.text().await.unwrap()).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "version": "1.21.0",
            "manifestSha256": served.manifest_sha256,
            "archiveSha256": served.archive_sha256,
            "source": "release"
        })
    );
}

#[cfg(unix)]
#[tokio::test]
async fn development_directory_refuses_escapes() {
    let outside = TempDir::new("serve-dev-outside");
    std::fs::write(outside.path().join("secret.txt"), "secret").unwrap();
    let dist = TempDir::new("serve-dev");
    std::fs::write(dist.path().join("index.html"), "<!doctype html>").unwrap();
    std::fs::write(dist.path().join("app.js.map"), "{}").unwrap();
    std::os::unix::fs::symlink(outside.path().join("secret.txt"), dist.path().join("link.txt")).unwrap();
    let state = Arc::new(
        WebState::new(
            test_config(),
            WebContent::Directory {
                root: dist.path().to_path_buf(),
                index: "index.html".to_owned(),
            },
        )
        .unwrap(),
    );
    let (base, task) = spawn(serve::router(state)).await;
    let client = client();
    for (path, status) in [
        ("/app/", StatusCode::OK),
        ("/app/link.txt", StatusCode::NOT_FOUND),
        ("/app/app.js.map", StatusCode::NOT_FOUND),
        ("/app/some/route", StatusCode::OK),
    ] {
        let response = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(response.status(), status, "{path}");
        assert!(!response.text().await.unwrap().contains("secret"), "{path}");
    }
    for raw in ["/app/%2e%2e/secret.txt", "/app/..%2fsecret.txt", "/%2e%2e/secret.txt"] {
        assert_eq!(raw_get(&base, raw).await, 404, "{raw}");
    }
    task.abort();
}

/// The production router (`server::router`): the web client under /app,
/// the health probe and the public status; nothing else is routed.
#[tokio::test]
async fn full_router_wiring() {
    let dir = TempDir::new("serve-full");
    let site = Site::new("1.21.0");
    let (bundle, _) = release_bundle(&dir, &site);
    let web = Arc::new(WebState::new(test_config(), WebContent::Bundle(Arc::new(bundle))).unwrap());
    let (base, task) = spawn(crate::server::router(web)).await;
    let client = client();

    let index = client.get(format!("{base}/app/")).send().await.unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    assert!(header(&index, "content-security-policy").starts_with("default-src 'none'"));
    let config_json = client.get(format!("{base}/app/runtime-config.json")).send().await.unwrap();
    assert_eq!(config_json.status(), StatusCode::OK);
    assert_eq!(
        client.get(format!("{base}/app/{APP_JS}")).send().await.unwrap().status(),
        StatusCode::OK
    );
    let health = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(health.text().await.unwrap(), "ok");
    let status = client.get(format!("{base}/status")).send().await.unwrap();
    assert_eq!(status.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&status.text().await.unwrap()).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "ok": true,
            "status": "online",
            "version": env!("CARGO_PKG_VERSION"),
            "latestVersion": "1.21.0"
        })
    );
    // Public CORS on the status for the showcase site.
    let cors = client
        .get(format!("{base}/status"))
        .header("origin", "https://showcase.example")
        .send()
        .await
        .unwrap();
    assert_eq!(header(&cors, "access-control-allow-origin"), "*");
    // Nothing else is routed.
    let unknown = client.get(format!("{base}/unknown")).send().await.unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    task.abort();
}

/// qxp.2 offered: `runtime-config.json` carries the validated section and
/// the page may reach the planes (CSP); not offered: neither.
#[tokio::test]
async fn qxp2_section_is_published_with_its_connect_sources() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let dir = TempDir::new("serve-qxp2");
    let file = dir.path().join("qxp2-client.json");
    let b64 = |n: usize| STANDARD.encode(vec![9u8; n]);
    std::fs::write(
        &file,
        serde_json::json!({
            "guichetUrl": "wss://planes.qxp.example/v2/guichet/rpc",
            "posteRpcUrl": "wss://planes.qxp.example/v2/poste/rpc",
            "posteFeedUrl": "wss://planes.qxp.example/v2/poste/feed",
            "vitrineUrl": "https://vitrine.qxp.example/v2/vitrine",
            "guichetStatic": b64(1216),
            "posteStatic": b64(1216),
            "checkpointKey": b64(1952),
            "logKey": b64(32),
            "issuer": "guichet.qxp.example",
            "origin": "poste.qxp.example",
            "feedId": 3,
            "inviteBase": "https://qxp.example/#invite=",
            "witnesses": [b64(1952)],
            "witnessThreshold": 1
        })
        .to_string(),
    )
    .unwrap();
    let site = Site::new("1.21.0");

    let mut config = test_config();
    config.qxp2.client_config = Some(file.display().to_string());
    let (bundle, _) = release_bundle(&dir, &site);
    let state = Arc::new(WebState::new(config, WebContent::Bundle(Arc::new(bundle))).unwrap());
    let (base, task) = spawn(serve::router(state)).await;
    let client = client();
    let index = client.get(format!("{base}/app/")).send().await.unwrap();
    let csp = header(&index, "content-security-policy");
    assert!(csp.contains("wss://planes.qxp.example"), "{csp}");
    assert!(csp.contains("https://vitrine.qxp.example"), "{csp}");
    let runtime: serde_json::Value = client
        .get(format!("{base}/app/runtime-config.json"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .map(|text| serde_json::from_str(&text).unwrap())
        .unwrap();
    assert_eq!(runtime["qxp2"]["enabled"], true);
    assert_eq!(runtime["qxp2"]["feedId"], 3);
    assert_eq!(runtime["qxp2"]["posteFeedUrl"], "wss://planes.qxp.example/v2/poste/feed");
    assert!(runtime["qxp2"].get("inviteBase").is_none());
    task.abort();

    let (bundle, _) = release_bundle(&dir, &site);
    let state = Arc::new(WebState::new(test_config(), WebContent::Bundle(Arc::new(bundle))).unwrap());
    let (base, task) = spawn(serve::router(state)).await;
    let runtime: serde_json::Value = client
        .get(format!("{base}/app/runtime-config.json"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .map(|text| serde_json::from_str(&text).unwrap())
        .unwrap();
    assert!(runtime.get("qxp2").is_none());
    let index = client.get(format!("{base}/app/")).send().await.unwrap();
    assert!(!header(&index, "content-security-policy").contains("planes.qxp.example"));
    task.abort();

    // A broken file stops the server instead of publishing half a section.
    std::fs::write(&file, "{\"guichetUrl\": \"https://x\"}").unwrap();
    let mut config = test_config();
    config.qxp2.client_config = Some(file.display().to_string());
    let (bundle, _) = release_bundle(&dir, &site);
    assert!(WebState::new(config, WebContent::Bundle(Arc::new(bundle))).is_err());
}

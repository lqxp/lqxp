//! Server administration API: signed requests
//! only (refusal, replay, expiry), no response names a user, registration
//! modes and invites, maintenance with GOAWAY, badges catalogue, reports,
//! audit chain (PostgreSQL required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;
use common::reports as sealed;

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine as _;
use common::{raw_connect, NativePlatform, NativeWs, Options, Planes};
use futures::{SinkExt, StreamExt};
use qxp_core::client::rpc::hello_message;
use qxp_core::client::Client;
use qxp_core::sig::{MlDsa65Key, MlDsa65Public};
use qxp_core::tokens::Context;
use qxp_core::translog::LogEntry;
use qxp_core::CoreError;
use qxp_planes::admin::{self, audit, auth, Admin};
use qxp_wire::body::{ErrorCode, Goaway, Subscribe, SUBSCRIBE_LEN};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane};
use serde_json::{json, Value};
use sqlx::Row;
use tokio_tungstenite::tungstenite::Message;

const WAIT: Duration = Duration::from_secs(15);
const PASSWORD: &str = "a long enough password";

struct Deployment {
    planes: Planes,
    admin: Arc<Admin>,
    /// Admin listener.
    base: String,
    key: MlDsa65Key,
    http: reqwest::Client,
}

impl Deployment {
    async fn start() -> Self {
        Self::start_with(MlDsa65Key::generate().unwrap()).await
    }

    async fn start_with(key: MlDsa65Key) -> Self {
        let planes = Planes::start(Options {
            admin_keys: vec![B64.encode(key.public())],
            ..Options::default()
        })
        .await;
        let admin = Admin::new(&planes.config, planes.guichet.clone(), planes.poste.clone(), planes.vitrine.clone(), planes.studio.clone())
            .unwrap();
        let base = serve(admin::router(admin.clone())).await;
        Self {
            planes,
            admin,
            base,
            key,
            http: reqwest::Client::new(),
        }
    }

    async fn send(&self, method: &str, path: &str, body: &[u8], headers: &[(&'static str, String)]) -> (u16, String) {
        let mut request = self
            .http
            .request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(body.to_vec());
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    /// A request signed by the operator key.
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, String) {
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let headers = auth::sign_request(&self.key, method, path, body.as_bytes(), qxp_planes::now_ms(), 60_000).unwrap();
        self.send(method, path, body.as_bytes(), &headers).await
    }

    async fn get(&self, path: &str) -> Value {
        let (status, text) = self.call("GET", path, None).await;
        assert_eq!(status, 200, "{path}: {text}");
        serde_json::from_str(&text).unwrap()
    }

    async fn ok(&self, method: &str, path: &str, body: Value) -> Value {
        let (status, text) = self.call(method, path, Some(body)).await;
        assert!((200..300).contains(&status), "{method} {path}: {status} {text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    /// A signed request with raw bytes, answered by raw bytes.
    async fn raw(&self, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let headers = auth::sign_request(&self.key, method, path, body, qxp_planes::now_ms(), 60_000).unwrap();
        let mut request = self.http.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), format!("{}{path}", self.base));
        for (name, value) in &headers {
            request = request.header(*name, value);
        }
        let response = request.body(body.to_vec()).send().await.unwrap();
        (response.status().as_u16(), response.bytes().await.unwrap().to_vec())
    }

    /// Makes this admin a reader.
    async fn read_reports(&self) -> sealed::Reader {
        let reader = sealed::Reader::of(&self.key);
        assert_eq!(self.raw("PUT", "/admin/v1/report-key", reader.key.public()).await.0, 204);
        reader
    }

    async fn report(&self, reader: &sealed::Reader, token: &[u8]) {
        let body = sealed::request(&self.planes, token, &[reader.key.public()], &sealed::threat());
        assert_eq!(sealed::send(&self.planes, &body).await.unwrap(), qxp_wire::body::ReportAck::Kept);
    }
}

async fn serve(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

fn login() -> String {
    format!("user{}", hex::encode(qxp_core::kdf::random::<4>().unwrap()))
}

async fn tokens(planes: &Planes, context: Context, n: u32) -> (Client, Vec<Vec<u8>>) {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(&login(), PASSWORD, "R").await.unwrap();
    c.refill_tokens(context, qxp_planes::today(), n).await.unwrap();
    let tokens: Vec<Vec<u8>> =
        c.state().tokens.iter().filter(|t| t.context == context.code()).map(|t| t.token.clone()).collect();
    assert!(tokens.len() >= n as usize);
    (c, tokens)
}

fn remote(e: &CoreError) -> Option<u16> {
    match e {
        CoreError::Remote(code) => Some(*code),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_need_a_fresh_signature_from_an_operator_key() {
    let d = Deployment::start().await;
    let path = "/admin/v1/overview";
    let now = qxp_planes::now_ms();

    assert_eq!(d.send("GET", path, b"", &[]).await.0, 401, "unsigned");
    let stranger = MlDsa65Key::generate().unwrap();
    let foreign = auth::sign_request(&stranger, "GET", path, b"", now, 60_000).unwrap();
    assert_eq!(d.send("GET", path, b"", &foreign).await.0, 401, "unknown key");

    let signed = auth::sign_request(&d.key, "GET", path, b"", now, 60_000).unwrap();
    assert_eq!(d.send("GET", path, b"", &signed).await.0, 200);
    assert_eq!(d.send("GET", path, b"", &signed).await.0, 401, "replay");

    let expired = auth::sign_request(&d.key, "GET", path, b"", now - 10_000, 1_000).unwrap();
    assert_eq!(d.send("GET", path, b"", &expired).await.0, 401, "expired");
    let far = auth::sign_request(&d.key, "GET", path, b"", now, auth::MAX_EXPIRY_AHEAD_MS + 60_000).unwrap();
    assert_eq!(d.send("GET", path, b"", &far).await.0, 401, "expiry too far ahead");

    // A signature does not move to another body, path or method.
    let body = br#"{"mode":"open"}"#;
    let put = auth::sign_request(&d.key, "PUT", "/admin/v1/registration", body, now, 60_000).unwrap();
    assert_eq!(d.send("PUT", "/admin/v1/registration", br#"{"mode":"closed"}"#, &put).await.0, 401);
    let moved = auth::sign_request(&d.key, "GET", "/admin/v1/limits", b"", now, 60_000).unwrap();
    assert_eq!(d.send("GET", path, b"", &moved).await.0, 401);
    let mut swapped = auth::sign_request(&d.key, "GET", path, b"", now, 60_000).unwrap();
    swapped[2].1 = (now + 120_000).to_string();
    assert_eq!(d.send("GET", path, b"", &swapped).await.0, 401, "expiry changed after signing");
    assert_eq!(d.admin_registration_mode(), "open", "the refused PUT changed nothing");

    let refusals = &d.get(path).await["auth_refusals"];
    assert_eq!(refusals["malformed"], 1);
    assert_eq!(refusals["unknown_key"], 1);
    assert_eq!(refusals["replay"], 1);
    assert_eq!(refusals["expired"], 2);
    assert_eq!(refusals["bad_signature"], 3);
    // The public listener has no admin route; refused requests left no
    // audit entry.
    let public = reqwest::get(format!("{}{path}", d.planes.http_base)).await.unwrap().status().as_u16();
    assert_eq!(public, 404);
    assert_eq!(d.get("/admin/v1/audit").await["entries"].as_array().unwrap().len(), 0);
    d.planes.cleanup().await;
}

impl Deployment {
    fn admin_registration_mode(&self) -> &'static str {
        match self.planes.guichet.registration_mode() {
            qxp_planes::guichet::registration::RegistrationMode::Open => "open",
            qxp_planes::guichet::registration::RegistrationMode::Invite => "invite",
            qxp_planes::guichet::registration::RegistrationMode::Closed => "closed",
        }
    }
}

/// Every string and key of a JSON value, recursively.
fn walk<'a>(v: &'a Value, keys: &mut Vec<&'a str>, strings: &mut Vec<&'a str>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                keys.push(k);
                walk(v, keys, strings);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| walk(v, keys, strings)),
        Value::String(s) => strings.push(s),
        _ => {}
    }
}

fn looks_like_ipv4(s: &str) -> bool {
    s.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .any(|w| w.split('.').count() == 4 && w.split('.').all(|p| !p.is_empty() && p.len() <= 3))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_response_names_a_user() {
    let d = Deployment::start().await;
    d.admin.sample().await;
    // Activity: two accounts, tokens, a deposit-paid report, invites, a
    // badge, a maintenance round trip.
    let logins = [login(), login()];
    let mut clients = Vec::new();
    for l in &logins {
        let mut c = Client::new(d.planes.client_config(), NativePlatform::boxed(), None).unwrap();
        c.register(l, PASSWORD, "Someone").await.unwrap();
        clients.push(c);
    }
    let token = clients[0].state().tokens.iter().find(|t| t.context == Context::Report.code()).unwrap().token.clone();
    let reader = d.read_reports().await;
    d.report(&reader, &token).await;
    d.ok("POST", "/admin/v1/invites", json!({ "count": 2, "days": 1 })).await;
    d.ok("POST", "/admin/v1/badges", json!({ "badge": "artist", "kind": "expression" })).await;
    d.ok("PUT", "/admin/v1/maintenance", json!({ "on": false })).await;
    d.admin.sample().await;

    // Everything that names someone, in every encoding a response could use.
    let mut secrets: Vec<String> = Vec::new();
    for l in &logins {
        let key = d.planes.guichet.login_key(l);
        secrets.extend([l.clone(), hex::encode(key), B64.encode(key), B64URL.encode(key)]);
    }
    let mut g = d.planes.guichet_db().await;
    for row in sqlx::query("SELECT id, account_id FROM sessions").fetch_all(&mut g).await.unwrap() {
        let id: Vec<u8> = row.get("id");
        secrets.extend([hex::encode(&id), B64.encode(&id), B64URL.encode(&id)]);
    }
    for c in &clients {
        for t in &c.state().tokens {
            secrets.extend([B64.encode(&t.token), B64URL.encode(&t.token), hex::encode(&t.token)]);
        }
    }
    let ports: Vec<String> = [d.planes.ports.planes, d.planes.ports.proxy, d.planes.ports.vitrine]
        .iter()
        .map(|a| a.port().to_string())
        .collect();
    const FORBIDDEN_KEYS: [&str; 12] = [
        "account", "account_id", "login", "login_key", "session", "user", "ip", "addr", "address", "label", "peer", "port",
    ];

    let mut checked = 0;
    for path in [
        "/admin/v1/overview",
        "/admin/v1/series",
        "/admin/v1/limits",
        "/admin/v1/registration",
        "/admin/v1/invites",
        "/admin/v1/badges",
        "/admin/v1/channels",
        "/admin/v1/witnesses",
        "/admin/v1/maintenance",
        "/admin/v1/reports/waiting",
        "/admin/v1/audit",
    ] {
        let value = d.get(path).await;
        let text = value.to_string();
        let (mut keys, mut strings) = (Vec::new(), Vec::new());
        walk(&value, &mut keys, &mut strings);
        for k in keys {
            let k = k.to_lowercase();
            assert!(!FORBIDDEN_KEYS.contains(&k.as_str()), "{path}: field {k}");
        }
        for s in &strings {
            assert!(!looks_like_ipv4(s), "{path}: address-like {s}");
            assert!(!s.contains("::1") && !s.contains("localhost"), "{path}: address-like {s}");
            assert!(!ports.iter().any(|p| s.ends_with(&format!(":{p}"))), "{path}: port in {s}");
        }
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{path} holds a user value");
        }
        checked += 1;
    }
    assert_eq!(checked, 11);
    // The counters moved with the activity.
    let overview = d.get("/admin/v1/overview").await;
    assert!(overview["accounts_total"].as_i64().unwrap() >= 2);
    assert_eq!(overview["reports_open"], 1);
    assert_eq!(overview["invites_outstanding"], 2);
    assert!(overview["db_bytes"].as_i64().unwrap() > 0);
    let series = d.get("/admin/v1/series").await;
    assert_eq!(series["interval_s"], 60);
    assert_eq!(series["samples"].as_array().unwrap().len(), 1);
    drop(g);
    d.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registration_modes_and_single_use_invites() {
    let d = Deployment::start().await;
    let new_client = || Client::new(d.planes.client_config(), NativePlatform::boxed(), None).unwrap();

    d.ok("PUT", "/admin/v1/registration", json!({ "mode": "closed" })).await;
    let e = new_client().register(&login(), PASSWORD, "C").await.unwrap_err();
    assert_eq!(remote(&e), Some(ErrorCode::Unsupported as u16), "{e:?}");

    d.ok("PUT", "/admin/v1/registration", json!({ "mode": "invite" })).await;
    let e = new_client().register(&login(), PASSWORD, "I").await.unwrap_err();
    assert_eq!(remote(&e), Some(ErrorCode::Unauthorized as u16), "{e:?}");
    let issued = d.ok("POST", "/admin/v1/invites", json!({ "count": 2, "days": 7 })).await;
    let invites: Vec<Vec<u8>> =
        issued["invites"].as_array().unwrap().iter().map(|t| B64URL.decode(t.as_str().unwrap()).unwrap()).collect();
    assert_eq!(invites.len(), 2);
    assert!(new_client().register_with_invite(&login(), PASSWORD, "I", &[0; 32]).await.is_err(), "unknown invite");
    new_client().register_with_invite(&login(), PASSWORD, "I", &invites[0]).await.unwrap();
    let e = new_client().register_with_invite(&login(), PASSWORD, "I", &invites[0]).await.unwrap_err();
    assert_eq!(remote(&e), Some(ErrorCode::Unauthorized as u16), "an invite is single-use");
    assert_eq!(d.get("/admin/v1/invites").await["outstanding"], 1);

    // Only hashes are stored, and the account row knows no invite.
    let mut g = d.planes.guichet_db().await;
    let hashes: Vec<Vec<u8>> = sqlx::query_scalar("SELECT hash FROM invites").fetch_all(&mut g).await.unwrap();
    assert_eq!(hashes.len(), 1);
    assert!(hashes.iter().all(|h| h != &invites[1]));
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns WHERE table_schema = 'guichet' AND table_name = 'accounts' ORDER BY 1",
    )
    .fetch_all(&mut g)
    .await
    .unwrap();
    assert!(!columns.iter().any(|c| c.contains("invite")), "{columns:?}");

    assert_eq!(d.ok("DELETE", "/admin/v1/invites", json!({})).await["revoked"], 1);
    let e = new_client().register_with_invite(&login(), PASSWORD, "I", &invites[1]).await.unwrap_err();
    assert_eq!(remote(&e), Some(ErrorCode::Unauthorized as u16), "a revoked invite");
    assert_eq!(d.call("POST", "/admin/v1/invites", Some(json!({ "count": 101, "days": 1 }))).await.0, 400);

    d.ok("PUT", "/admin/v1/registration", json!({ "mode": "open" })).await;
    new_client().register(&login(), PASSWORD, "O").await.unwrap();
    // The mode survives a restart of the Guichet's cache.
    let mode: i16 = sqlx::query_scalar("SELECT registration FROM settings").fetch_one(&mut g).await.unwrap();
    assert_eq!(mode, 0);

    // The actions, never a token.
    let log = d.get("/admin/v1/audit").await;
    let text = log.to_string();
    for t in &invites {
        assert!(!text.contains(&B64URL.encode(t)) && !text.contains(&hex::encode(qxp_core::kdf::sha256(&[b"qxp/invite/v1", t]))));
    }
    let actions: Vec<&str> = log["entries"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(actions, ["registration.set", "registration.set", "invites.issue", "invites.revoke", "registration.set"]);
    drop(g);
    d.planes.cleanup().await;
}

fn message(records: &[(u8, u64, &[u8])]) -> Vec<u8> {
    let mut b = MessageBuilder::new(Direction::ClientToServer);
    for (code, rid, body) in records {
        b.push(*code, Flags::NONE, *rid, body).unwrap();
    }
    b.finish().unwrap()
}

async fn next_records(ws: &mut NativeWs) -> Option<Vec<(u8, u64, Vec<u8>)>> {
    loop {
        match tokio::time::timeout(WAIT, ws.next()).await.expect("server silent") {
            Some(Ok(Message::Binary(b))) => {
                let parsed = decode_message(&b, Direction::ServerToClient).unwrap();
                return Some(parsed.records().map(|r| (r.op, r.rid, r.body.to_vec())).collect());
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Text(_))) => panic!("text frame"),
            None | Some(Ok(Message::Close(_)) | Err(_)) => return None,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn maintenance_refuses_new_connections_and_sends_goaway() {
    let d = Deployment::start().await;
    let (_c, tokens) = tokens(&d.planes, Context::Subscribe, 2).await;
    let feed = format!("{}/v2/poste/feed", d.planes.ws_base);
    let mut ws = raw_connect(&feed, None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Poste).unwrap())).await.unwrap();
    next_records(&mut ws).await.expect("WELCOME");
    let mut body = [0u8; SUBSCRIBE_LEN];
    let slot = u16::try_from(d.planes.slot_now() & 0xffff).unwrap();
    Subscribe { feed_id: 1, mode: qxp_wire::body::SUBSCRIBE_LIVE, slot, from_seq: 0, token: &tokens[0] }.encode(&mut body).unwrap();
    ws.send(Message::Binary(message(&[(op::SUBSCRIBE, 1, &body)]))).await.unwrap();
    let records = next_records(&mut ws).await.unwrap();
    assert!(records.iter().any(|r| r.0 == op::SUBSCRIBED), "{records:?}");

    d.ok("PUT", "/admin/v1/maintenance", json!({ "on": true, "retry_after_s": 30 })).await;
    let mut seen = Vec::new();
    while let Some(records) = next_records(&mut ws).await {
        seen.extend(records);
    }
    let goaway = seen.iter().find(|r| r.0 == op::GOAWAY).unwrap_or_else(|| panic!("no GOAWAY: {seen:?}"));
    let goaway = Goaway::decode(&goaway.2).unwrap();
    assert_eq!((goaway.reason, goaway.retry_after_ms), (ErrorCode::Unavailable as u16, 30_000));
    for path in ["/v2/poste/feed", "/v2/poste/rpc", "/v2/guichet/rpc", "/v2/studio"] {
        let e = raw_connect(&format!("{}{path}", d.planes.ws_base), None, true).await.unwrap_err();
        assert!(e.contains("503"), "{path}: {e}");
    }
    assert_eq!(d.get("/admin/v1/maintenance").await, json!({ "on": true, "retry_after_s": 30 }));
    assert_eq!(d.call("PUT", "/admin/v1/maintenance", Some(json!({ "on": true, "retry_after_s": 3601 }))).await.0, 400);

    d.ok("PUT", "/admin/v1/maintenance", json!({ "on": false })).await;
    let mut ws = raw_connect(&feed, None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Poste).unwrap())).await.unwrap();
    next_records(&mut ws).await.expect("WELCOME after maintenance");
    d.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn badge_catalogue_keeps_trust_apart_and_sixteen_at_most() {
    let d = Deployment::start().await;
    for reserved in ["admin", "staff", "system"] {
        assert_eq!(d.call("POST", "/admin/v1/badges", Some(json!({ "badge": reserved, "kind": "trust" }))).await.0, 409);
        assert_eq!(d.call("DELETE", &format!("/admin/v1/badges/{reserved}"), None).await.0, 409);
    }
    let paid_trust = json!({ "badge": "gold", "kind": "trust", "paid": true });
    assert_eq!(d.call("POST", "/admin/v1/badges", Some(paid_trust)).await.0, 400);
    assert_eq!(d.call("POST", "/admin/v1/badges", Some(json!({ "badge": "Bad Id", "kind": "trust" }))).await.0, 400);
    d.ok("POST", "/admin/v1/badges", json!({ "badge": "gold", "kind": "expression", "paid": true })).await;
    assert_eq!(d.call("POST", "/admin/v1/badges", Some(json!({ "badge": "gold", "kind": "expression" }))).await.0, 409);
    d.ok("POST", "/admin/v1/badges", json!({ "badge": "verified-link", "kind": "trust" })).await;
    for i in 2..16 {
        d.ok("POST", "/admin/v1/badges", json!({ "badge": format!("b{i}"), "kind": "expression" })).await;
    }
    assert_eq!(d.call("POST", "/admin/v1/badges", Some(json!({ "badge": "b16", "kind": "expression" }))).await.0, 409);
    let list = d.get("/admin/v1/badges").await;
    assert_eq!(list["badges"].as_array().unwrap().len(), 3 + 16);
    let gold = list["badges"].as_array().unwrap().iter().find(|b| b["badge"] == "gold").unwrap();
    assert_eq!((&gold["kind"], &gold["paid"]), (&json!("expression"), &json!(true)));

    // The database refuses a paid trust badge whatever the code does.
    let mut g = d.planes.guichet_db().await;
    let e = sqlx::query("UPDATE badge_catalog SET kind = 1 WHERE badge = 'gold'").execute(&mut g).await.unwrap_err();
    assert_eq!(e.as_database_error().unwrap().code().as_deref(), Some("23514"));
    assert_eq!(d.call("DELETE", "/admin/v1/badges/gold", None).await.0, 204);
    assert_eq!(d.call("DELETE", "/admin/v1/badges/gold", None).await.0, 404);
    drop(g);
    d.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_device_reads_marks_and_erases_its_own_reports() {
    let d = Deployment::start().await;
    let (_c, tokens) = tokens(&d.planes, Context::Report, 2).await;
    for path in ["/admin/v1/reports", "/admin/v1/reports/waiting"] {
        assert_eq!(d.send("GET", path, b"", &[]).await.0, 401, "{path} unsigned");
    }
    assert_eq!(d.raw("PUT", "/admin/v1/report-key", &[0xff; 1_216]).await.0, 400);
    assert_eq!(d.raw("PUT", "/admin/v1/report-key", b"").await.0, 400);
    let reader = d.read_reports().await;
    d.read_reports().await;
    assert_eq!(d.get("/admin/v1/reports/waiting").await, json!({ "newest": 0, "count": 0, "since_day": 0 }));
    d.report(&reader, &tokens[0]).await;
    d.report(&reader, &tokens[1]).await;

    let page = |bytes: Vec<u8>| qxp_core::report::ReportPage::decode(&bytes).unwrap();
    let list = page(d.raw("GET", "/admin/v1/reports", b"").await.1);
    assert_eq!((list.waiting, list.reports.len()), (2, 2));
    let first = &list.reports[0];
    let read = reader.key.open(&first.part, &first.list, &sealed::server(&d.planes)).unwrap();
    assert_eq!(read.words, sealed::threat().words);
    let waiting = d.get("/admin/v1/reports/waiting").await;
    assert_eq!(waiting, json!({ "newest": first.id, "count": 2, "since_day": qxp_planes::today() }));

    let path = format!("/admin/v1/reports/{}", first.id);
    d.ok("POST", &path, json!({ "done": true })).await;
    assert_eq!(d.get("/admin/v1/overview").await["reports_open"], 1);
    d.ok("POST", &path, json!({ "done": false })).await;
    let older = page(d.raw("GET", &format!("/admin/v1/reports?before={}", first.id), b"").await.1);
    assert_eq!((older.waiting, older.reports.len()), (2, 1));
    assert_eq!(d.call("DELETE", &path, None).await.0, 204);
    assert_eq!(d.call("DELETE", &path, None).await.0, 404);
    assert_eq!(d.call("POST", &path, Some(json!({ "done": true }))).await.0, 404);

    // No column could name the reporter.
    let mut p = d.planes.poste_db().await;
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns WHERE table_schema = 'poste' AND table_name = 'reports' ORDER BY 1",
    )
    .fetch_all(&mut p)
    .await
    .unwrap();
    assert_eq!(columns, ["assignee", "category", "content", "hour", "id", "state"]);
    drop(p);
    // The journal says who reads, once, and nothing about a report.
    let audit = d.get("/admin/v1/audit").await;
    let entries = audit["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{audit}");
    assert_eq!(entries[0]["action"], "report.reader");
    // The listed admins stay readers; the retention ends reports.
    assert_eq!(d.admin.refresh_report_readers().await.unwrap(), 0);
    let now = qxp_planes::now_ms();
    d.planes.poste.hub.purge_at(now).await.unwrap();
    assert_eq!(d.get("/admin/v1/reports/waiting").await["count"], 1);
    d.planes.poste.hub.purge_at(now + 31 * 86_400_000).await.unwrap();
    assert_eq!(d.get("/admin/v1/reports/waiting").await["count"], 1, "a date that jumped deletes no report");
    for day in 1..=31 {
        d.planes.poste.hub.purge_at(now + day * 86_400_000).await.unwrap();
    }
    assert_eq!(d.get("/admin/v1/reports/waiting").await["count"], 0);
    // The old public intake is gone.
    assert_eq!(d.http.post(format!("{}/v2/reports", d.planes.http_base)).send().await.unwrap().status().as_u16(), 404);
    d.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_log_is_chained_signed_and_append_only() {
    let d = Deployment::start().await;
    d.ok("PUT", "/admin/v1/registration", json!({ "mode": "invite" })).await;
    d.ok("POST", "/admin/v1/badges", json!({ "badge": "early-bird", "kind": "expression" })).await;
    d.ok("PUT", "/admin/v1/maintenance", json!({ "on": true, "retry_after_s": 5 })).await;
    d.ok("PUT", "/admin/v1/maintenance", json!({ "on": false })).await;
    // Reads leave no entry.
    d.get("/admin/v1/overview").await;

    let log = d.get("/admin/v1/audit").await;
    let entries: Vec<audit::AuditEntry> = serde_json::from_value(log["entries"].clone()).unwrap();
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().all(|e| e.operator == hex::encode(d.key.key_id())));
    let public = MlDsa65Public::from_bytes(&B64.decode(log["public_key"].as_str().unwrap()).unwrap()).unwrap();
    audit::verify_chain(&public, &entries).unwrap();
    let mut forged = entries.clone();
    forged[1].detail = r#"{"badge":"other","kind":"expression","paid":false}"#.into();
    assert!(audit::verify_chain(&public, &forged).is_err());
    let mut dropped = entries.clone();
    dropped.remove(1);
    assert!(audit::verify_chain(&public, &dropped).is_err());
    assert_eq!(d.get("/admin/v1/audit?from=2").await["entries"].as_array().unwrap().len(), 2);

    let mut g = d.planes.guichet_db().await;
    for sql in ["UPDATE admin_audit SET action = 'x'", "DELETE FROM admin_audit"] {
        let e = sqlx::query(sql).execute(&mut g).await.unwrap_err();
        assert_eq!(e.as_database_error().unwrap().code().as_deref(), Some("P0001"), "{sql}");
    }
    drop(g);
    d.planes.cleanup().await;
}

/// The audit heads published in the Vitrine log, in log order.
async fn published_audit_heads(planes: &Planes) -> Vec<(u64, [u8; 32])> {
    let size = planes.vitrine.head().await.tree_size;
    planes
        .vitrine
        .entries(0, size)
        .await
        .iter()
        .filter_map(|e| match LogEntry::decode(&B64.decode(e).unwrap()) {
            Ok(LogEntry::AdminAuditHead { size, head }) => Some((size, head)),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_head_is_published_in_the_vitrine_log_and_pins_the_chain() {
    let d = Deployment::start().await;
    d.ok("PUT", "/admin/v1/registration", json!({ "mode": "invite" })).await;
    d.ok("POST", "/admin/v1/badges", json!({ "badge": "early-bird", "kind": "expression" })).await;
    let published = d.admin.publish_audit_head().await.unwrap().expect("a head to publish");
    assert_eq!(published.size, 2);
    assert_eq!(published_audit_heads(&d.planes).await, [(2, published.head)]);
    // Nothing moved: nothing published again.
    assert_eq!(d.admin.publish_audit_head().await.unwrap(), None);

    let log = d.get("/admin/v1/audit").await;
    let entries: Vec<audit::AuditEntry> = serde_json::from_value(log["entries"].clone()).unwrap();
    let public = MlDsa65Public::from_bytes(&B64.decode(log["public_key"].as_str().unwrap()).unwrap()).unwrap();
    audit::verify_against(&public, &entries, &published).unwrap();

    // Whoever holds the audit key can rewrite a valid chain; the published
    // head catches it.
    let seed: [u8; 32] = std::fs::read(d.planes.key_dir.join(audit::AUDIT_KEY_FILE)).unwrap().try_into().unwrap();
    let key = MlDsa65Key::from_seed(&seed);
    let mut rewritten = entries.clone();
    rewritten[1].detail = r#"{"badge":"other","kind":"expression","paid":false}"#.into();
    let mut prev = [0u8; 32];
    for e in &mut rewritten {
        let operator: [u8; 32] = hex::decode(&e.operator).unwrap().try_into().unwrap();
        let message = audit::entry_message(e.seq, e.hour, &operator, &e.action, &e.detail, &prev);
        let signature = key.sign(&message, audit::AUDIT_CONTEXT).unwrap();
        e.prev = hex::encode(prev);
        e.signature = B64.encode(signature);
        prev = audit::entry_hash(&message, &signature);
    }
    audit::verify_chain(&public, &rewritten).unwrap();
    assert!(audit::verify_against(&public, &rewritten, &published).is_err(), "a rewritten chain passed");
    let mut short = entries.clone();
    short.pop();
    assert!(audit::verify_against(&public, &short, &published).is_err(), "a truncated chain passed");

    // A later action moves the head; the next publication covers it.
    d.ok("PUT", "/admin/v1/maintenance", json!({ "on": false })).await;
    let next = d.admin.publish_audit_head().await.unwrap().expect("the head moved");
    assert_eq!(next.size, 3);
    assert_eq!(published_audit_heads(&d.planes).await, [(2, published.head), (3, next.head)]);
    d.planes.cleanup().await;
}

/// A deposit straight into the hub.
async fn deposit(planes: &Planes) {
    let id = qxp_core::kdf::random::<16>().unwrap();
    let label = qxp_core::kdf::random::<32>().unwrap();
    let generation = qxp_core::kdf::random::<32>().unwrap();
    let envelope = vec![7u8; qxp_wire::body::ENVELOPE_LEN];
    let req = qxp_planes::poste::feed::DepositReq {
        id: &id,
        label: &label,
        envelope: &envelope,
        generation_id: &generation,
        digest: qxp_core::kdf::random::<32>().unwrap(),
        nonce: qxp_core::kdf::random::<32>().unwrap(),
        token_day: qxp_planes::today(),
    };
    planes.poste.hub.deposit(&req, || Ok(())).await.unwrap();
}

/// A nonce outlives its expiry by a day: a date a little ahead may be set
/// back, and the request would be accepted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_nonce_is_kept_for_a_day() {
    let d = Deployment::start().await;
    let mut g = d.planes.guichet_db().await;
    let now = i64::try_from(qxp_planes::now_ms()).unwrap();
    for (nonce, age) in [(1u8, 3_600_000), (2, 2 * 86_400_000)] {
        sqlx::query("INSERT INTO admin_nonces (request_nonce, expiry_ms) VALUES ($1, $2)")
            .bind(vec![nonce; 16])
            .bind(now - age)
            .execute(&mut g)
            .await
            .unwrap();
    }
    d.ok("PUT", "/admin/v1/maintenance", json!({ "on": false })).await;
    let expired = sqlx::query("SELECT request_nonce FROM admin_nonces WHERE expiry_ms < $1").bind(now).fetch_all(&mut g).await.unwrap();
    assert_eq!(expired.iter().map(|r| r.get::<Vec<u8>, _>(0)).collect::<Vec<_>>(), [vec![1u8; 16]]);
    drop(g);
    d.planes.cleanup().await;
}

/// An event count of a minute: a number of at least 5, or "<5".
fn bucket(v: &Value) -> Option<u64> {
    match v {
        Value::String(s) if s == "<5" => None,
        Value::Number(n) => {
            let n = n.as_u64().unwrap();
            assert!(n >= admin::MIN_BUCKET, "a count of {n} was shown");
            Some(n)
        }
        other => panic!("not a bucket: {other}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn minute_buckets_below_five_events_are_not_shown() {
    let d = Deployment::start().await;
    d.admin.sample().await;
    for _ in 0..2 {
        deposit(&d.planes).await;
    }
    d.admin.sample().await;
    for _ in 0..6 {
        deposit(&d.planes).await;
    }
    d.admin.sample().await;

    let series = d.get("/admin/v1/series").await;
    let samples = series["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 2);
    assert_eq!(bucket(&samples[0]["deposits"]), None, "2 deposits");
    assert_eq!(bucket(&samples[1]["deposits"]), Some(6));
    for s in samples {
        bucket(&s["errors"]);
        assert_eq!(bucket(&s["witness_failures"]), None);
    }
    let last = &d.get("/admin/v1/overview").await["last_minute"];
    assert_eq!(bucket(&last["deposits"]), Some(6));
    assert_eq!(bucket(&last["witness_failures"]), None);
    d.planes.cleanup().await;
}

/// An operator grants and revokes a catalogue badge on an
/// account by login; the account's client sees it at its next login, and
/// each change is a signed audit entry that does not carry the login.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operators_grant_and_revoke_account_badges() {
    let d = Deployment::start().await;
    let l = login();
    let mut c = Client::new(d.planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(&l, PASSWORD, "B").await.unwrap();
    assert!(c.badges().is_empty());
    let path = |login: &str, badge: &str| format!("/admin/v1/accounts/{login}/badges/{badge}");
    let held = |v: Value| -> Vec<String> { serde_json::from_value(v["badges"].clone()).unwrap() };

    // Only a badge of the catalogue can be granted.
    assert_eq!(d.call("POST", &path(&l, "early"), None).await.0, 404, "not in the catalogue");
    d.ok("POST", "/admin/v1/badges", json!({ "badge": "early", "kind": "expression" })).await;
    assert_eq!(d.send("POST", &path(&l, "early"), b"", &[]).await.0, 401, "unsigned");
    assert_eq!(d.call("POST", &path(&l, "early"), None).await.0, 204);
    assert_eq!(d.call("POST", &path(&l, "early"), None).await.0, 409, "already granted");
    assert_eq!(d.call("POST", &path(&l, "admin"), None).await.0, 409, "reserved");
    assert_eq!(d.call("POST", &path(&l, "Bad%20Id"), None).await.0, 400);
    assert_eq!(d.call("POST", &path(&login(), "early"), None).await.0, 404, "no such account");
    assert_eq!(d.planes.guichet.account_badges(&l).await.unwrap(), ["early"]);
    // The admin section lists an account's badges by login, to revoke one.
    assert_eq!(held(d.get(&format!("/admin/v1/accounts/{l}/badges")).await), ["early"]);
    assert_eq!(d.call("GET", &format!("/admin/v1/accounts/{}/badges", login()), None).await.0, 404);
    let mut again = Client::new(d.planes.client_config(), NativePlatform::boxed(), None).unwrap();
    again.login(&l, PASSWORD).await.unwrap();
    assert_eq!(again.badges(), ["early"]);
    d.planes.guichet.ensure_issuer_keys().await.unwrap();
    again.badge_proof("early", b"g", &[1; 32]).await.unwrap();

    // Sixteen catalogue badges at most, so sixteen per account at most.
    for i in 0..15 {
        d.ok("POST", "/admin/v1/badges", json!({ "badge": format!("b{i}"), "kind": "expression" })).await;
        assert_eq!(d.call("POST", &path(&l, &format!("b{i}")), None).await.0, 204);
    }
    assert_eq!(d.call("POST", &path(&l, "b15"), None).await.0, 404);
    assert_eq!(held(d.get(&format!("/admin/v1/accounts/{l}/badges")).await).len(), 16);
    for i in 0..14 {
        assert_eq!(d.call("DELETE", &path(&l, &format!("b{i}")), None).await.0, 204);
    }
    // A badge taken out of the catalogue leaves every account.
    assert_eq!(d.call("DELETE", "/admin/v1/badges/b14", None).await.0, 204);
    assert_eq!(d.planes.guichet.account_badges(&l).await.unwrap(), ["early"]);

    assert_eq!(d.call("DELETE", &path(&l, "early"), None).await.0, 204);
    assert_eq!(d.call("DELETE", &path(&l, "early"), None).await.0, 404);
    assert!(d.planes.guichet.account_badges(&l).await.unwrap().is_empty());
    // Revoked: the Guichet issues no new proof of it.
    let refused = again.badge_proof("early", b"g", &[1; 32]).await.unwrap_err();
    assert_eq!(remote(&refused), Some(qxp_wire::body::ErrorCode::Unauthorized as u16));

    let log = d.get("/admin/v1/audit").await;
    let entries: Vec<audit::AuditEntry> = serde_json::from_value(log["entries"].clone()).unwrap();
    let actions: Vec<&str> = entries.iter().filter(|e| e.action.starts_with("badge.grant") || e.action.starts_with("badge.revoke")).map(|e| e.action.as_str()).collect();
    assert_eq!(actions.first(), Some(&"badge.grant"));
    assert_eq!(actions.last(), Some(&"badge.revoke"));
    assert_eq!(actions.len(), 1 + 15 + 14 + 1);
    assert!(entries.iter().all(|e| !e.detail.contains(&l)), "the login stays out of the log");
    let public = MlDsa65Public::from_bytes(&B64.decode(log["public_key"].as_str().unwrap()).unwrap()).unwrap();
    audit::verify_chain(&public, &entries).unwrap();
    d.planes.cleanup().await;
}

/// Only a request signed by an operator key of this server, fresh,
/// used once (also across a restart) and for exactly that method, path and
/// body changes an account's badges; nothing else does, and the public
/// listener has no such route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_operator_changes_badges() {
    let d = Deployment::start().await;
    d.ok("POST", "/admin/v1/badges", json!({ "badge": "early", "kind": "expression" })).await;
    d.ok("POST", "/admin/v1/badges", json!({ "badge": "other", "kind": "expression" })).await;
    let (a, b) = (login(), login());
    for l in [&a, &b] {
        let mut c = Client::new(d.planes.client_config(), NativePlatform::boxed(), None).unwrap();
        c.register(l, PASSWORD, "X").await.unwrap();
    }
    let path = |login: &str, badge: &str| format!("/admin/v1/accounts/{login}/badges/{badge}");
    let now = qxp_planes::now_ms();
    let none = |d: &Deployment, l: &str| {
        let guichet = d.planes.guichet.clone();
        let l = l.to_owned();
        async move { guichet.account_badges(&l).await.unwrap().is_empty() }
    };

    for method in ["POST", "DELETE", "GET"] {
        let p = if method == "GET" { format!("/admin/v1/accounts/{a}/badges") } else { path(&a, "early") };
        assert_eq!(d.send(method, &p, b"", &[]).await.0, 401, "{method}: no key");
        // A key this server does not list: an account's own key, another
        // server's operator key.
        let stranger = MlDsa65Key::generate().unwrap();
        assert_eq!(d.send(method, &p, b"", &auth::sign_request(&stranger, method, &p, b"", now, 60_000).unwrap()).await.0, 401, "{method}: unknown key");
        // The operator's key id with another key's signature.
        let mut spoofed = auth::sign_request(&stranger, method, &p, b"", now, 60_000).unwrap();
        spoofed[0].1 = hex::encode(d.key.key_id());
        assert_eq!(d.send(method, &p, b"", &spoofed).await.0, 401, "{method}: spoofed key id");
        let expired = auth::sign_request(&d.key, method, &p, b"", now - 120_000, 60_000).unwrap();
        assert_eq!(d.send(method, &p, b"", &expired).await.0, 401, "{method}: expired");
        // No route on the public listener.
        let public = d.http.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), format!("{}{p}", d.planes.http_base)).send().await.unwrap();
        assert!(matches!(public.status().as_u16(), 404 | 405), "{method}: public listener");
    }
    assert!(none(&d, &a).await);

    // A signature does not move to another account, badge, method or body.
    let signed = auth::sign_request(&d.key, "POST", &path(&a, "early"), b"", now, 60_000).unwrap();
    assert_eq!(d.send("POST", &path(&b, "early"), b"", &signed).await.0, 401, "other login");
    assert_eq!(d.send("POST", &path(&a, "other"), b"", &signed).await.0, 401, "other badge");
    assert_eq!(d.send("DELETE", &path(&a, "early"), b"", &signed).await.0, 401, "other method");
    assert_eq!(d.send("POST", &path(&a, "early"), b"x", &signed).await.0, 401, "other body");
    assert!(none(&d, &a).await && none(&d, &b).await);
    assert_eq!(d.send("POST", &path(&a, "early"), b"", &signed).await.0, 204);

    // Replays: on the same process, and after a restart (a new Admin on the
    // same database) while the signature has not expired yet.
    let revoke = auth::sign_request(&d.key, "DELETE", &path(&a, "early"), b"", qxp_planes::now_ms(), 60_000).unwrap();
    assert_eq!(d.send("DELETE", &path(&a, "early"), b"", &revoke).await.0, 204);
    assert_eq!(d.send("POST", &path(&a, "early"), b"", &signed).await.0, 401, "replayed grant");
    let restarted = Admin::new(&d.planes.config, d.planes.guichet.clone(), d.planes.poste.clone(), d.planes.vitrine.clone(), d.planes.studio.clone()).unwrap();
    let restarted_base = serve(admin::router(restarted)).await;
    let replay = |headers: Vec<(&'static str, String)>| {
        let url = format!("{restarted_base}{}", path(&a, "early"));
        let http = d.http.clone();
        async move {
            let mut r = http.post(url);
            for (k, v) in headers {
                r = r.header(k, v);
            }
            r.send().await.unwrap().status().as_u16()
        }
    };
    assert_eq!(replay(signed.clone()).await, 401, "grant replayed after a restart");
    assert!(none(&d, &a).await);

    // A key taken out of the configuration no longer works.
    let mut config = d.planes.config.clone();
    config.admin_keys = vec![B64.encode(MlDsa65Key::generate().unwrap().public())];
    let rotated = Admin::new(&config, d.planes.guichet.clone(), d.planes.poste.clone(), d.planes.vitrine.clone(), d.planes.studio.clone()).unwrap();
    let rotated_base = serve(admin::router(rotated)).await;
    let fresh = auth::sign_request(&d.key, "POST", &path(&a, "early"), b"", qxp_planes::now_ms(), 60_000).unwrap();
    let mut r = d.http.post(format!("{rotated_base}{}", path(&a, "early")));
    for (k, v) in fresh {
        r = r.header(k, v);
    }
    assert_eq!(r.send().await.unwrap().status().as_u16(), 401, "a removed operator key");
    assert!(none(&d, &a).await);

    // The log has the one grant and the one revoke, by login key only.
    let entries: Vec<audit::AuditEntry> = serde_json::from_value(d.get("/admin/v1/audit").await["entries"].clone()).unwrap();
    let changes: Vec<&audit::AuditEntry> = entries.iter().filter(|e| e.action == "badge.grant" || e.action == "badge.revoke").collect();
    assert_eq!(changes.len(), 2);
    let key = hex::encode(d.planes.guichet.login_key(&a));
    for e in &changes {
        assert!(!e.detail.contains(&a) && !e.detail.contains(&b));
        let detail: Value = serde_json::from_str(&e.detail).unwrap();
        let mut fields: Vec<&str> = detail.as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort_unstable();
        assert_eq!(fields, ["account", "badge"]);
        assert_eq!(detail["account"], key.as_str());
    }
    d.planes.cleanup().await;
}

/// The web client calls the admin listener from its own origin: only the
/// configured origins get CORS answers, and a preflight carries no grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_listener_answers_cors_for_the_configured_origins_only() {
    let d = Deployment::start().await;
    let preflight = |origin: &str| {
        d.http
            .request(reqwest::Method::OPTIONS, format!("{}/admin/v1/badges", d.base))
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "qxp-admin-key,qxp-admin-nonce,qxp-admin-expiry,qxp-admin-signature,content-type")
            .send()
    };
    let allowed = d.planes.config.allowed_origins[0].clone();
    let ok = preflight(&allowed).await.unwrap();
    assert_eq!(ok.headers().get("access-control-allow-origin").unwrap(), allowed.as_str());
    let other = preflight("https://evil.example").await.unwrap();
    assert!(other.headers().get("access-control-allow-origin").is_none());
    assert_eq!(d.get("/admin/v1/audit").await["entries"].as_array().unwrap().len(), 0);
    d.planes.cleanup().await;
}

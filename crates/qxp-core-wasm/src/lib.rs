//! WebAssembly bindings of the `qxp.2` client for the web worker:
//! the browser runs exactly the Rust code of `qxp-core`; only the
//! platform (WebSocket, fetch, timers) is provided here.
//!
//! The JavaScript side must serialize calls on one [`QxpClient`] (one
//! operation at a time); `syncFeed(idleMs)` returns after at most `idleMs`
//! of silence so other operations interleave with the feed, and
//! `waitFeed` sleeps until a frame, a deadline of the core or a wake
//! promise the worker resolves when a request is queued.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::cell::RefCell;
use std::rc::Rc;

use async_trait::async_trait;
use futures::channel::{mpsc, oneshot};
use futures::future::{select, Either, LocalBoxFuture};
use futures::StreamExt;
use js_sys::{Function, Promise, Reflect, Uint8Array};
use qxp_core::client::channel::ChannelConn;
use qxp_core::client::feedconn::{reconnect_delay, ControlFrames, FeedConn, FeedStatus, FeedWake};
use qxp_core::client::{Client, ClientConfig, Platform, Socket};
use qxp_core::signedconfig::ConfigFault;
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{BinaryType, MessageEvent, WebSocket};

mod api_account;
mod api_admin;
mod api_call_log;
mod api_callhost;
mod api_callprefs;
mod api_calls;
mod api_channel;
mod api_chat_flags;
mod api_config;
mod api_contacts;
mod api_devices;
mod api_emoji;
mod api_files;
mod api_forward;
mod api_group_info;
mod api_groups;
mod api_group_links;
mod api_group_trust;
mod api_household;
mod api_message_extras;
mod api_messages;
mod api_pin;
mod api_saved;
mod api_profile;
mod api_settings;
mod api_shared_media;
mod api_silent;
mod api_typed;

/// Time allowed to open a WebSocket.
const CONNECT_TIMEOUT_MS: u64 = 10_000;

fn js_error(e: &CoreError) -> JsError {
    // Static messages only (CoreError never carries peer data).
    match e {
        CoreError::Remote(code) => JsError::new(&format!("remote:{code}")),
        other => JsError::new(&other.to_string()),
    }
}

fn global_fn(name: &str) -> Result<Function, CoreError> {
    Reflect::get(&js_sys::global(), &JsValue::from_str(name))
        .ok()
        .and_then(|f| f.dyn_into::<Function>().ok())
        .ok_or(CoreError::Network("missing browser API"))
}

fn sleep_ms(ms: u64) -> LocalBoxFuture<'static, ()> {
    let mut id = JsValue::UNDEFINED;
    let promise = Promise::new(&mut |resolve, _reject| {
        if let Ok(set_timeout) = global_fn("setTimeout") {
            let delay = JsValue::from_f64(ms as f64);
            id = set_timeout.call2(&js_sys::global(), &resolve, &delay).unwrap_or(JsValue::UNDEFINED);
        }
    });
    Box::pin(Timer { id, fired: JsFuture::from(promise) })
}

/// A `setTimeout` cleared when dropped: a read cut short by a frame or a
/// wake leaves no timer behind to wake the worker for nothing.
struct Timer {
    id: JsValue,
    fired: JsFuture,
}

impl std::future::Future for Timer {
    type Output = ();

    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        std::pin::Pin::new(&mut self.fired).poll(cx).map(|_| ())
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        if let Ok(clear) = global_fn("clearTimeout") {
            let _ = clear.call1(&js_sys::global(), &self.id);
        }
    }
}

enum Incoming {
    Frame(Vec<u8>),
    Closed,
    Bad,
}

struct BrowserSocket {
    ws: WebSocket,
    rx: mpsc::UnboundedReceiver<Incoming>,
    // Kept alive as long as the socket.
    _on_message: Closure<dyn FnMut(MessageEvent)>,
    _on_close: Closure<dyn FnMut(JsValue)>,
}

impl Drop for BrowserSocket {
    fn drop(&mut self) {
        self.ws.set_onmessage(None);
        self.ws.set_onclose(None);
        self.ws.set_onerror(None);
        self.ws.set_onopen(None);
        let _ = self.ws.close();
    }
}

#[async_trait(?Send)]
impl Socket for BrowserSocket {
    async fn send(&mut self, frame: Vec<u8>) -> qxp_core::Result<()> {
        if self.ws.ready_state() != WebSocket::OPEN {
            return Err(CoreError::Network("closed"));
        }
        self.ws
            .send_with_u8_array(&frame)
            .map_err(|_| CoreError::Network("send"))
    }

    async fn recv(&mut self, timeout_ms: u64) -> qxp_core::Result<Option<Vec<u8>>> {
        match select(self.rx.next(), sleep_ms(timeout_ms)).await {
            Either::Left((Some(Incoming::Frame(f)), _)) => Ok(Some(f)),
            Either::Left((Some(Incoming::Closed) | None, _)) => Ok(None),
            Either::Left((Some(Incoming::Bad), _)) => Err(CoreError::Network("text frame")),
            Either::Right(_) => Err(CoreError::Timeout),
        }
    }

    async fn close(&mut self) {
        let _ = self.ws.close();
    }
}

async fn open_socket(url: &str) -> qxp_core::Result<BrowserSocket> {
    let ws = WebSocket::new_with_str(url, qxp_core::client::rpc::SUBPROTOCOL)
        .map_err(|_| CoreError::Network("connect"))?;
    ws.set_binary_type(BinaryType::Arraybuffer);
    let (tx, rx) = mpsc::unbounded();
    let message_tx = tx.clone();
    let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
        let data = event.data();
        let item = match data.dyn_into::<js_sys::ArrayBuffer>() {
            Ok(buffer) => Incoming::Frame(Uint8Array::new(&buffer).to_vec()),
            Err(_) => Incoming::Bad,
        };
        let _ = message_tx.unbounded_send(item);
    });
    let close_tx = tx;
    let on_close = Closure::<dyn FnMut(JsValue)>::new(move |_| {
        let _ = close_tx.unbounded_send(Incoming::Closed);
    });
    ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));

    let (open_tx, open_rx) = oneshot::channel::<bool>();
    let open_tx = Rc::new(RefCell::new(Some(open_tx)));
    let ok_tx = open_tx.clone();
    let on_open = Closure::<dyn FnMut(JsValue)>::new(move |_| {
        if let Some(t) = ok_tx.borrow_mut().take() {
            let _ = t.send(true);
        }
    });
    let on_error = Closure::<dyn FnMut(JsValue)>::new(move |_| {
        if let Some(t) = open_tx.borrow_mut().take() {
            let _ = t.send(false);
        }
    });
    ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));
    ws.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    let socket = BrowserSocket {
        ws,
        rx,
        _on_message: on_message,
        _on_close: on_close,
    };
    let opened = matches!(
        select(open_rx, sleep_ms(CONNECT_TIMEOUT_MS)).await,
        Either::Left((Ok(true), _))
    );
    socket.ws.set_onopen(None);
    socket.ws.set_onerror(None);
    drop(on_open);
    drop(on_error);
    // The server must have selected qxp.2 (no silent downgrade).
    if !opened || socket.ws.protocol() != qxp_core::client::rpc::SUBPROTOCOL {
        return Err(CoreError::Network("connect"));
    }
    Ok(socket)
}

/// GET of a public document; the caller bounds the wait.
async fn fetch_bytes(url: &str) -> qxp_core::Result<Vec<u8>> {
    let fetch = global_fn("fetch")?;
    let promise = fetch
        .call1(&js_sys::global(), &JsValue::from_str(url))
        .map_err(|_| CoreError::Network("fetch"))?;
    let response: web_sys::Response = JsFuture::from(Promise::from(promise))
        .await
        .map_err(|_| CoreError::Network("fetch"))?
        .dyn_into()
        .map_err(|_| CoreError::Network("fetch"))?;
    if !response.ok() {
        return Err(CoreError::Network("http status"));
    }
    // Refused before reading when announced too large; the core
    // checks the length read as well.
    let announced = response.headers().get("content-length").ok().flatten().and_then(|n| n.parse::<usize>().ok());
    if announced.is_some_and(|n| n > qxp_core::client::transport::HTTP_MAX_BODY) {
        return Err(CoreError::Network("response too large"));
    }
    let buffer = JsFuture::from(response.array_buffer().map_err(|_| CoreError::Network("body"))?)
        .await
        .map_err(|_| CoreError::Network("body"))?;
    Ok(Uint8Array::new(&buffer).to_vec())
}

struct BrowserPlatform;

#[async_trait(?Send)]
impl Platform for BrowserPlatform {
    async fn connect(&self, url: &str) -> qxp_core::Result<Box<dyn Socket>> {
        Ok(Box::new(open_socket(url).await?))
    }

    async fn http_get(&self, url: &str) -> qxp_core::Result<Vec<u8>> {
        let get = Box::pin(fetch_bytes(url));
        match select(get, sleep_ms(qxp_core::client::transport::HTTP_TIMEOUT_MS)).await {
            Either::Left((body, _)) => body,
            Either::Right(_) => Err(CoreError::Timeout),
        }
    }

    fn now_ms(&self) -> u64 {
        js_sys::Date::now() as u64
    }

    fn sleep(&self, ms: u64) -> LocalBoxFuture<'static, ()> {
        sleep_ms(ms)
    }

    fn control_frames(&self) -> ControlFrames {
        // WHATWG WebSockets §5: pings are not exposed to scripts.
        ControlFrames::Hidden
    }
}

/// The client as seen from JavaScript.
#[wasm_bindgen]
pub struct QxpClient {
    client: Client,
    feed: Option<FeedConn>,
    channel: Option<ChannelConn>,
    /// The Studio membership of the running call.
    call: Option<qxp_core::client::calls::CallConn>,
}

fn context_of(name: &str) -> Result<Context, JsError> {
    Context::ALL
        .into_iter()
        .find(|c| c.name() == name)
        .ok_or_else(|| JsError::new("unknown token context"))
}

#[wasm_bindgen]
impl QxpClient {
    /// Creates a client from its JSON configuration and an optional state
    /// previously returned by `exportState` (already decrypted).
    /// Throws a `QxpError`: `invalid` for a malformed configuration,
    /// `stateCorrupted` for a state that cannot be opened.
    #[wasm_bindgen(constructor)]
    pub fn new(config_json: &str, state: Option<Vec<u8>>) -> Result<QxpClient, JsValue> {
        let config: ClientConfig =
            serde_json::from_str(config_json).map_err(|_| api_typed::error(&CoreError::Config(ConfigFault::Invalid)))?;
        let client =
            Client::new(config, Box::new(BrowserPlatform), state.as_deref()).map_err(|e| api_typed::refused(&e, state.is_some()))?;
        Ok(Self {
            client,
            feed: None,
            channel: None,
            call: None,
        })
    }

    /// `invite`: the 32 bytes of a personal invitation. A server
    /// that registers by invite only refuses a sign-up without a valid one
    /// with `remote:3` (`unauthorized`).
    pub async fn register(
        &mut self,
        login: String,
        password: String,
        display_name: String,
        invite: Option<Vec<u8>>,
    ) -> Result<(), JsError> {
        self.client
            .register_with_invite(&login, &password, &display_name, invite.as_deref().unwrap_or_default())
            .await
            .map_err(|e| js_error(&e))
    }

    pub async fn login(&mut self, login: String, password: String) -> Result<(), JsError> {
        self.client.login(&login, &password).await.map_err(|e| js_error(&e))
    }

    #[wasm_bindgen(js_name = isLoggedIn)]
    pub fn is_logged_in(&self) -> bool {
        self.client.state().session.is_some()
    }

    pub fn login_name(&self) -> Option<String> {
        self.client.state().login.clone()
    }

    #[wasm_bindgen(js_name = createInvite)]
    pub async fn create_invite(&mut self) -> Result<String, JsError> {
        self.client.create_invite().await.map_err(|e| js_error(&e))
    }

    #[wasm_bindgen(js_name = acceptInvite)]
    pub async fn accept_invite(&mut self, link: String) -> Result<String, JsError> {
        self.client.accept_invite(&link).await.map_err(|e| js_error(&e))
    }

    #[wasm_bindgen(js_name = selfUpdate)]
    pub async fn self_update(&mut self, contact_id: String) -> Result<(), JsError> {
        self.client.self_update(&contact_id).await.map_err(|e| js_error(&e))
    }

    /// New contact key in a conversation; the safety number changes.
    #[wasm_bindgen(js_name = rotateContactKey)]
    pub async fn rotate_contact_key(&mut self, contact_id: String) -> Result<(), JsError> {
        self.client.rotate_contact_key(&contact_id).await.map_err(|e| js_error(&e))
    }

    #[wasm_bindgen(js_name = flushPending)]
    pub async fn flush_pending(&mut self) -> Result<(), JsError> {
        self.client.flush_pending().await.map_err(|e| js_error(&e))
    }

    /// Withdraws tokens in advance (e.g. at a random time).
    #[wasm_bindgen(js_name = refillTokens)]
    pub async fn refill_tokens(&mut self, context: String, count: u32) -> Result<u32, JsError> {
        let context = context_of(&context)?;
        let today = qxp_core::client::day_of(js_sys::Date::now() as u64);
        let n = self
            .client
            .refill_tokens(context, today, count)
            .await
            .map_err(|e| js_error(&e))?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    #[wasm_bindgen(js_name = safetyNumber)]
    pub fn safety_number(&self, contact_id: String) -> Result<String, JsError> {
        self.client.safety_number(&contact_id).map_err(|e| js_error(&e))
    }

    /// Fingerprint of the identity key, for the devices of the household
    /// only: contacts compare per-conversation safety numbers and
    /// never see this key.
    pub fn fingerprint(&self) -> Result<String, JsError> {
        let ik = self.client.identity_public().map_err(|e| js_error(&e))?;
        Ok(qxp_core::identity::fingerprint(&ik))
    }

    /// State to persist (encrypt it before storing).
    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&mut self) -> Result<Vec<u8>, JsError> {
        self.client.export_state().map_err(|e| js_error(&e))
    }

    #[wasm_bindgen(js_name = isDirty)]
    pub fn is_dirty(&self) -> bool {
        self.client.is_dirty()
    }

    #[wasm_bindgen(js_name = feedConnected)]
    pub fn feed_connected(&self) -> bool {
        self.feed.is_some()
    }

    /// Opens the feed: a live connection for the current slot, paid by
    /// one subscription token. `syncFeed` opens the next slot's connection
    /// itself when its rotation time comes.
    #[wasm_bindgen(js_name = connectFeed)]
    pub async fn connect_feed(&mut self) -> Result<(), JsError> {
        if let Some(old) = self.feed.take() {
            old.close().await;
        }
        let conn = self.client.connect_feed().await.map_err(|e| js_error(&e))?;
        self.feed = Some(conn);
        Ok(())
    }

    /// Feed silence (ms) after which the worker reconnects: 16 min, since
    /// the browser never shows the Poste's pings. Count the silence
    /// across `syncFeed` calls: a frame arrived when
    /// `diagnostics().feedCounts.frames` grew.
    #[wasm_bindgen(js_name = feedIdleTimeoutMs)]
    pub fn feed_idle_timeout_ms(&self) -> u32 {
        u32::try_from(self.client.feed_idle_timeout_ms()).unwrap_or(u32::MAX)
    }

    /// Time (ms) until the connection of the next slot opens (0 without a
    /// feed connection). A `syncFeed` running then opens it; a worker that
    /// pauses the feed resumes it by that time.
    #[wasm_bindgen(js_name = nextRotationMs)]
    pub fn next_rotation_ms(&self) -> u32 {
        self.feed.as_ref().map_or(0, |conn| u32::try_from(self.client.next_rotation_ms(conn)).unwrap_or(u32::MAX))
    }

    /// Processes the feed until it is silent for `idle_ms`. Returns
    /// `"continue"`, or `"reconnect"` (the connection was dropped; wait
    /// `reconnectDelay(attempt)` then call `connectFeed`).
    #[wasm_bindgen(js_name = syncFeed)]
    pub async fn sync_feed(&mut self, idle_ms: u32) -> Result<String, JsError> {
        let Some(mut conn) = self.feed.take() else {
            return Ok("reconnect".into());
        };
        match self.client.sync_feed(&mut conn, u64::from(idle_ms)).await {
            Ok(FeedStatus::Continue) => {
                self.feed = Some(conn);
                Ok("continue".into())
            }
            Ok(FeedStatus::Reconnect) | Err(_) => {
                conn.close().await;
                Ok("reconnect".into())
            }
        }
    }

    /// Reads the feed until something needs the worker, without polling:
    /// `"quiet"` (frames came, the feed fell quiet: save and show the
    /// events), `"maintenance"` (run `maintenance` now), `"woken"` (`wake`
    /// resolved: a request waits), `"silent"` (nothing heard for
    /// `feedIdleTimeoutMs`: close and reconnect) or `"reconnect"` (the
    /// connection was dropped). `lastMaintenanceMs` and `periodMs`: the
    /// grid on which the worker ran `maintenance` so far. An open channel
    /// is read in the same wait: its posts end in `"quiet"` like frames,
    /// and `"channel"` means its connection was closed (call `openChannel`
    /// again after `reconnectDelay(attempt)`).
    #[wasm_bindgen(js_name = waitFeed, unchecked_return_type = "\"quiet\" | \"maintenance\" | \"woken\" | \"silent\" | \"reconnect\" | \"channel\"")]
    pub async fn wait_feed(&mut self, quiet_ms: u32, last_maintenance_ms: f64, period_ms: u32, wake: Promise) -> Result<JsValue, JsError> {
        let Some(mut conn) = self.feed.take() else {
            return Ok("reconnect".into());
        };
        let grid = (last_maintenance_ms as u64, u64::from(period_ms));
        let woken = async move {
            let _ = JsFuture::from(wake).await;
        };
        let mut channel = self.channel.take();
        let wake = self.client.wait_feed_and_channel(&mut conn, u64::from(quiet_ms), grid, woken, channel.as_mut()).await;
        // Taken only when lost: a `channel.take()` in the scrutinee dropped
        // (and so closed) the open connection after every other wake.
        if matches!(wake, Ok(FeedWake::ChannelReconnect)) {
            if let Some(lost) = channel.take() {
                self.client.close_channel(lost).await;
            }
        }
        self.channel = channel;
        let status = match wake {
            Ok(FeedWake::Quiet) => "quiet",
            Ok(FeedWake::Maintenance) => "maintenance",
            Ok(FeedWake::Woken) => "woken",
            Ok(FeedWake::Silent) => "silent",
            Ok(FeedWake::ChannelReconnect) => "channel",
            Ok(FeedWake::Reconnect) | Err(_) => {
                conn.close().await;
                return Ok("reconnect".into());
            }
        };
        self.feed = Some(conn);
        Ok(status.into())
    }

    /// The next instant of the grid `lastMs + k * periodMs` at which
    /// `maintenance` has work, or the drawn time of a shaped send if that
    /// comes first; `undefined` when logged out.
    #[wasm_bindgen(js_name = nextMaintenanceTick)]
    pub fn next_maintenance_tick(&self, last_ms: f64, period_ms: u32) -> Option<f64> {
        self.client.next_maintenance_tick(last_ms as u64, u64::from(period_ms)).map(|t| t as f64)
    }

    #[wasm_bindgen(js_name = closeFeed)]
    pub async fn close_feed(&mut self) {
        if let Some(conn) = self.feed.take() {
            conn.close().await;
        }
        self.client.close_connections().await;
    }

    /// Pending deposits not yet seen in the verified feed.
    #[wasm_bindgen(js_name = pendingDeposits)]
    pub fn pending_deposits(&self) -> u32 {
        u32::try_from(self.client.pending_deposits()).unwrap_or(u32::MAX)
    }

    /// A split view of the feed was seen and not acknowledged: the feed is
    /// not followed until `acknowledgeFeedSplitView`.
    #[wasm_bindgen(js_name = feedSplitView)]
    pub fn feed_split_view(&self) -> bool {
        self.client.feed_split_view()
    }

    #[wasm_bindgen(js_name = acknowledgeFeedSplitView)]
    pub fn acknowledge_feed_split_view(&mut self) {
        self.client.acknowledge_feed_split_view();
    }
}

#[wasm_bindgen]
impl QxpClient {
    /// Diagnostic counters (no secret, no content).
    #[wasm_bindgen(unchecked_return_type = "Diagnostics")]
    pub fn diagnostics(&self) -> Result<JsValue, JsValue> {
        api_typed::to_js(&self.client.diagnostics())
    }
}

/// Silence after which a feed connection is dead (ms): a worker that
/// reconnects on silence must wait at least this long.
#[wasm_bindgen(js_name = feedIdleTimeoutMs)]
pub fn feed_idle_timeout_ms() -> u32 {
    u32::try_from(qxp_core::client::feedconn::FEED_IDLE_TIMEOUT_MS).unwrap_or(u32::MAX)
}

/// Backoff before the reconnection number `attempt` (ms).
#[wasm_bindgen(js_name = reconnectDelay)]
pub fn reconnect_delay_ms(attempt: u32) -> u32 {
    u32::try_from(reconnect_delay(attempt)).unwrap_or(u32::MAX)
}

/// Protocol version spoken by this build.
#[wasm_bindgen(js_name = protocolVersion)]
pub fn protocol_version() -> u32 {
    u32::from(qxp_core::client::rpc::WIRE_VERSION)
}

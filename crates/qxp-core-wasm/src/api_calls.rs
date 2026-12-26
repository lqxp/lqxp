//! Calls API (signalling). Ringing, answers and hang-ups go through the
//! conversation; while a call runs, `connectCall` holds one Studio
//! membership that `syncCall(idleMs)` drives like `syncFeed`. Events come
//! from `takeEvents()` (`callIncoming`, `callMissed`, `callState`, `callPeer`,
//! `callSignal`, `callMediaState`, `callRelay`). Methods throw / reject
//! with a `QxpError` (`{ error: ErrorCode }`).
//!
//! Media frames go through [`CallFrames`], a separate object holding only
//! the frame keys of the membership: the encoded-transform handlers call
//! it directly, while `syncCall` may be waiting on the network.

use qxp_core::call::live::LiveTrack;
use qxp_core::client::calls::{CallFrames as CoreFrames, CallStatus};
use qxp_core::model::{CallId, CallMedia, CallPeer, CallReaction, CallTransport, MediaFlags, StreamLayer};
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

fn call_id(text: &str) -> Result<CallId, JsValue> {
    CallId::from_text(text).map_err(|e| error(&e))
}

fn from_js<T: serde::de::DeserializeOwned>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| error(&CoreError::Invalid))
}

#[wasm_bindgen]
impl QxpClient {
    /// Opens the voice room of a group (it never rings); resolves with its
    /// call id. Then `connectCall`. A call that ends with `roomChanged` is
    /// joined again the same way.
    #[wasm_bindgen(js_name = joinRoom, unchecked_return_type = "CallId")]
    pub fn join_room(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let call = self.client.join_room(&id.to_text()).map_err(|e| error(&e))?;
        to_js(&call)
    }

    /// Calls a contact or a group; resolves with the call id once the invitation is
    /// queued (it leaves with the send delay). Then `connectCall`.
    #[wasm_bindgen(js_name = startCall, unchecked_return_type = "CallId")]
    pub async fn start_call(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "CallMedia")] media: JsValue,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let media: CallMedia = from_js(media)?;
        let call = self.client.start_call(&id.to_text(), media).await.map_err(|e| error(&e))?;
        to_js(&call)
    }

    /// Answers a ringing call. Then `connectCall`.
    #[wasm_bindgen(js_name = acceptCall)]
    pub async fn accept_call(&mut self, #[wasm_bindgen(unchecked_param_type = "CallId")] call: String) -> Result<(), JsValue> {
        let call = call_id(&call)?;
        self.client.accept_call(&call).await.map_err(|e| error(&e))
    }

    #[wasm_bindgen(js_name = declineCall)]
    pub async fn decline_call(&mut self, #[wasm_bindgen(unchecked_param_type = "CallId")] call: String) -> Result<(), JsValue> {
        let call = call_id(&call)?;
        self.client.decline_call(&call).await.map_err(|e| error(&e))
    }

    /// Stops our call before it is answered.
    #[wasm_bindgen(js_name = cancelCall)]
    pub async fn cancel_call(&mut self, #[wasm_bindgen(unchecked_param_type = "CallId")] call: String) -> Result<(), JsValue> {
        let call = call_id(&call)?;
        self.leave_studio(&call).await;
        self.client.cancel_call(&call).await.map_err(|e| error(&e))
    }

    /// Leaves the call: the Studio first, then the hang-up message.
    #[wasm_bindgen(js_name = hangUp)]
    pub async fn hang_up(&mut self, #[wasm_bindgen(unchecked_param_type = "CallId")] call: String) -> Result<(), JsValue> {
        let call = call_id(&call)?;
        let conn = match self.call.take() {
            Some(conn) if conn.call() == call => Some(conn),
            other => {
                self.call = other;
                None
            }
        };
        self.client.hang_up(&call, conn).await.map_err(|e| error(&e))
    }

    /// Joins the Studio for a call we placed or accepted (one call at a
    /// time; joining another leaves the first).
    #[wasm_bindgen(js_name = connectCall)]
    pub async fn connect_call(&mut self, #[wasm_bindgen(unchecked_param_type = "CallId")] call: String) -> Result<(), JsValue> {
        let call = call_id(&call)?;
        if let Some(old) = self.call.take() {
            self.client.close_call(old).await;
        }
        let conn = self.client.connect_call(&call).await.map_err(|e| error(&e))?;
        self.call = Some(conn);
        Ok(())
    }

    /// Joins the Studio of a call to watch a broadcast (Go Live): receive
    /// only, and only frames under the broadcaster's verified manifests.
    #[wasm_bindgen(js_name = watchCall)]
    pub async fn watch_call(&mut self, #[wasm_bindgen(unchecked_param_type = "CallId")] call: String) -> Result<(), JsValue> {
        let call = call_id(&call)?;
        if let Some(old) = self.call.take() {
            self.client.close_call(old).await;
        }
        let conn = self.client.watch_call(&call).await.map_err(|e| error(&e))?;
        self.call = Some(conn);
        Ok(())
    }

    /// Goes live in the connected call: our sound (track 0) and camera
    /// (track 1, `video_layers` simulcast layers, 0 for none) under signed
    /// manifests.
    #[wasm_bindgen(js_name = startLive)]
    pub async fn start_live(&mut self, video_layers: u8) -> Result<(), JsValue> {
        let mut tracks = vec![LiveTrack { track: 0, video: false, layers: 1 }];
        if video_layers > 0 {
            tracks.push(LiveTrack { track: 1, video: true, layers: video_layers });
        }
        let mut conn = self.call.take().ok_or_else(|| error(&CoreError::NotFound))?;
        let started = self.client.start_live(&mut conn, &tracks).await;
        self.call = Some(conn);
        started.map_err(|e| error(&e))
    }

    /// Ends our broadcast; the call goes on.
    #[wasm_bindgen(js_name = stopLive)]
    pub fn stop_live(&mut self) -> Result<(), JsValue> {
        let conn = self.call.as_mut().ok_or_else(|| error(&CoreError::NotFound))?;
        self.client.stop_live(conn).map_err(|e| error(&e))
    }

    /// Processes the Studio until it is silent for `idle_ms`. Resolves
    /// `"continue"`, or `"ended"` once the call ended (the membership is
    /// closed then), or `"none"` without a membership.
    #[wasm_bindgen(js_name = syncCall, unchecked_return_type = "\"continue\" | \"ended\" | \"none\"")]
    pub async fn sync_call(&mut self, idle_ms: u32) -> Result<JsValue, JsValue> {
        let Some(mut conn) = self.call.take() else {
            return Ok(JsValue::from_str("none"));
        };
        match self.client.sync_call(&mut conn, u64::from(idle_ms)).await {
            Ok(CallStatus::Continue) => {
                self.call = Some(conn);
                Ok(JsValue::from_str("continue"))
            }
            Ok(CallStatus::Ended) => {
                self.client.close_call(conn).await;
                Ok(JsValue::from_str("ended"))
            }
            Err(e) => {
                self.call = Some(conn);
                Err(error(&e))
            }
        }
    }

    /// Session data (SDP, ICE restart) to one member, or to all of them
    /// when `to` is absent; at most 12 232 bytes.
    #[wasm_bindgen(js_name = sendCallSignal)]
    pub async fn send_call_signal(
        &mut self,
        payload: Vec<u8>,
        #[wasm_bindgen(unchecked_param_type = "CallPeer | undefined")] to: Option<u32>,
    ) -> Result<(), JsValue> {
        let mut conn = self.call.take().ok_or_else(|| error(&CoreError::NotFound))?;
        let sent = self.client.send_call_signal(&mut conn, to.map(CallPeer), &payload).await;
        self.call = Some(conn);
        sent.map_err(|e| error(&e))
    }

    /// Asks the media relay for a media session over `transport`
    /// (`"direct"` when left out, once the IP notice was shown, or
    /// `"tor"`): TURN credentials come in a `callRelay` event
    /// (`kind: "turn"`), the native stream token for `"tor"`.
    #[wasm_bindgen(js_name = openCallMedia)]
    pub async fn open_call_media(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "CallTransport | undefined")] transport: Option<String>,
    ) -> Result<(), JsValue> {
        let transport: CallTransport = match transport {
            Some(t) => from_js(JsValue::from_str(&t))?,
            None => CallTransport::Direct,
        };
        let mut conn = self.call.take().ok_or_else(|| error(&CoreError::NotFound))?;
        let sent = self.client.open_call_media(&mut conn, transport).await;
        self.call = Some(conn);
        sent.map_err(|e| error(&e))
    }

    /// Our one SDP offer to the media relay; its answer comes in a
    /// `callRelay` event (`kind: "answer"`).
    #[wasm_bindgen(js_name = offerCallMedia)]
    pub async fn offer_call_media(&mut self, sdp: String) -> Result<(), JsValue> {
        let mut conn = self.call.take().ok_or_else(|| error(&CoreError::NotFound))?;
        let sent = self.client.send_call_media_offer(&mut conn, &sdp).await;
        self.call = Some(conn);
        sent.map_err(|e| error(&e))
    }

    /// Same as `offerCallMedia`, under its earlier name.
    #[wasm_bindgen(js_name = sendCallMediaOffer)]
    pub async fn send_call_media_offer(&mut self, sdp: String) -> Result<(), JsValue> {
        self.offer_call_media(sdp).await
    }

    /// Asks the relay to take our screen in a call joined without video;
    /// its answer comes in a `callRelay` event (`kind: "screen"`).
    #[wasm_bindgen(js_name = requestCallScreen)]
    pub async fn request_call_screen(&mut self) -> Result<(), JsValue> {
        let mut conn = self.call.take().ok_or_else(|| error(&CoreError::NotFound))?;
        let sent = self.client.request_call_screen(&mut conn).await;
        self.call = Some(conn);
        sent.map_err(|e| error(&e))
    }

    /// The frame keys of the call we are connected to.
    #[wasm_bindgen(js_name = callFrames)]
    pub fn call_frames(&self) -> Result<CallFrames, JsValue> {
        let conn = self.call.as_ref().ok_or_else(|| error(&CoreError::NotFound))?;
        Ok(CallFrames { inner: conn.frames() })
    }

    /// Our microphone, camera, screen, deafened and hand flags, for the
    /// other members.
    #[wasm_bindgen(js_name = setMediaState)]
    pub async fn set_media_state(&mut self, #[wasm_bindgen(unchecked_param_type = "MediaFlags")] media: JsValue) -> Result<(), JsValue> {
        let media: MediaFlags = from_js(media)?;
        let mut conn = self.call.take().ok_or_else(|| error(&CoreError::NotFound))?;
        let sent = self.client.set_media_state(&mut conn, media).await;
        self.call = Some(conn);
        sent.map_err(|e| error(&e))
    }

    /// Chooses the layer of each received stream (absent layer: stop it).
    #[wasm_bindgen(js_name = selectLayers)]
    pub async fn select_layers(&mut self, #[wasm_bindgen(unchecked_param_type = "StreamLayer[]")] choices: JsValue) -> Result<(), JsValue> {
        let choices: Vec<StreamLayer> = from_js(choices)?;
        let mut conn = self.call.take().ok_or_else(|| error(&CoreError::NotFound))?;
        let sent = self.client.select_layers(&mut conn, &choices).await;
        self.call = Some(conn);
        sent.map_err(|e| error(&e))
    }

    /// Shows a reaction to the other members, once.
    #[wasm_bindgen(js_name = sendReaction)]
    pub async fn send_reaction(&mut self, #[wasm_bindgen(unchecked_param_type = "CallReaction")] reaction: JsValue) -> Result<(), JsValue> {
        let reaction: CallReaction = from_js(reaction)?;
        let mut conn = self.call.take().ok_or_else(|| error(&CoreError::NotFound))?;
        let sent = self.client.send_reaction(&mut conn, reaction).await;
        self.call = Some(conn);
        sent.map_err(|e| error(&e))
    }

    /// Calls of this device that have not ended.
    #[wasm_bindgen(js_name = callList, unchecked_return_type = "CallView[]")]
    pub fn call_list(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.calls())
    }
}

impl QxpClient {
    async fn leave_studio(&mut self, call: &CallId) {
        match self.call.take() {
            Some(conn) if conn.call() == *call => self.client.close_call(conn).await,
            other => self.call = other,
        }
    }
}

/// Frame encryption of one call membership (SFrame, RFC 9605, under keys
/// from the conversation's MLS exporter). Stays usable while the client is
/// busy; it no longer learns new members once the membership closes.
#[wasm_bindgen]
pub struct CallFrames {
    inner: CoreFrames,
}

#[wasm_bindgen]
impl CallFrames {
    /// Pads `payload` to a multiple of `slot` bytes and encrypts it; the
    /// frame goes in the statement list of `track`.
    pub fn encrypt(&self, payload: &[u8], slot: u32, track: u8) -> Result<Vec<u8>, JsValue> {
        let slot = usize::try_from(slot).map_err(|_| error(&CoreError::Invalid))?;
        self.inner.encrypt(payload, slot, track).map_err(|e| error(&e))
    }

    /// Decrypts a frame that came on a stream of member `peer` (from the
    /// relay's stream lines); a frame of any other member, or one its
    /// sender's statements do not cover, throws.
    #[wasm_bindgen(js_name = decryptFrom)]
    pub fn decrypt_from(&self, frame: &[u8], peer: u32) -> Result<Vec<u8>, JsValue> {
        let now = js_sys::Date::now() as u64;
        self.inner.decrypt_from(frame, peer, now).map_err(|e| error(&e))
    }

    /// Our statements to send on the relay's data channel, one message each.
    #[wasm_bindgen(js_name = takeStatements, unchecked_return_type = "Uint8Array[]")]
    pub fn take_statements(&self) -> Result<js_sys::Array, JsValue> {
        let now = js_sys::Date::now() as u64;
        let sealed = self.inner.take_statements(now).map_err(|e| error(&e))?;
        Ok(sealed.iter().map(|s| js_sys::Uint8Array::from(s.as_slice())).collect())
    }

    /// A message of the relay's data channel (a member's statement or
    /// broadcast manifest);
    /// throws (and counts) when it does not verify.
    #[wasm_bindgen(js_name = onStatement)]
    pub fn on_statement(&self, message: &[u8]) -> Result<(), JsValue> {
        let now = js_sys::Date::now() as u64;
        self.inner.on_statement(message, now).map_err(|e| error(&e))
    }

    #[wasm_bindgen(unchecked_return_type = "FrameCounts")]
    pub fn counts(&self) -> Result<JsValue, JsValue> {
        to_js(&self.inner.counts().map_err(|e| error(&e))?)
    }
}

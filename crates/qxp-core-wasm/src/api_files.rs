//! Attachments (SAR): metadata removal before sealing, the send path of
//! the composer, the viewer state of each part, automatic downloads and
//! the media cache. Errors are `QxpError` (`{ error: ErrorCode }`).
//!
//! The vault keeps the cache blobs: after `transferStep` or
//! `maintenance`, write every `exportMediaBlobs()` entry under its
//! `media` id and `piece` (delete every piece of `media` when `bytes` is
//! absent), with `exportState()`. A video, an audio file or a file can be
//! read while it downloads: `attachmentState` then gives `stream`, whose
//! first `readable` pieces open with `openMediaPiece`. An image or a voice
//! memo is `checking` once every chunk is in: hand its blobs to
//! `checkMedia` before anything of it is shown.
//!
//! Voice memos: record with WebCodecs `AudioEncoder` (Opus, mono, 48 kHz,
//! `bitrateMode: "constant"`, `bitrate` from `settings().voiceBitrate`,
//! 20 ms frames), pack the frames with `packVoice` and send the result as
//! kind `voice` with a waveform; play a received one from `voiceFrames`.

use qxp_core::attachment::{pack_voice, parse_voice, strip_metadata, VOICE_FRAME_US, VOICE_SAMPLE_RATE};
use qxp_core::model::{
    FileKind, MediaId, MediaPart, MessageId, NetworkInfo, OutgoingAttachment, VoiceBitrate, VoiceFrames,
};
use qxp_core::CoreError;
use serde::de::DeserializeOwned;
use wasm_bindgen::prelude::*;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

fn from_js<T: DeserializeOwned>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| error(&CoreError::Invalid))
}

fn message(text: &str) -> Result<MessageId, JsValue> {
    MessageId::from_text(text).map_err(|e| error(&e))
}

/// Returns the JPEG, PNG or WebP without EXIF (except its orientation),
/// XMP, IPTC, ICC profile, comments, text chunks or trailing data.
/// Rejects `unsupported` for any other format (re-encode it through a
/// canvas, or send it as a file after the notice) and `invalid` for a
/// broken image.
#[wasm_bindgen(js_name = stripMetadata)]
pub fn strip(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    strip_metadata(bytes).map_err(|e| error(&CoreError::from(e)))
}

/// Whether a picked image announces more pixels than may be decoded
/// (`MAX_IMAGE_PIXELS`); false for a format whose size is not read here.
#[wasm_bindgen(js_name = imageTooLarge)]
#[must_use]
pub fn image_too_large(bytes: &[u8]) -> bool {
    qxp_core::attachment::image_pixels(bytes).is_some_and(|p| p > qxp_core::attachment::MAX_IMAGE_PIXELS)
}

/// Packs the frames of a voice memo: `frames` the encoder's chunks
/// concatenated, `lengths[i]` the byte length of chunk `i`. Rejects
/// `invalid` for a frame larger than the bitrate allows (the encoder was
/// not in constant-bitrate mode) or lengths that do not add up, `tooLarge`
/// past 15 minutes.
#[wasm_bindgen(js_name = packVoice)]
pub fn pack(#[wasm_bindgen(unchecked_param_type = "VoiceBitrate")] bitrate: JsValue, frames: &[u8], lengths: &[u8]) -> Result<Vec<u8>, JsValue> {
    let bitrate: VoiceBitrate = from_js(bitrate)?;
    pack_voice(bitrate, frames, lengths).map_err(|e| error(&CoreError::from(e)))
}

/// The frames of a voice memo (a `ready` part whose render policy is
/// `voiceMemo`), for `AudioDecoder`.
#[wasm_bindgen(js_name = voiceFrames, unchecked_return_type = "VoiceFrames")]
pub fn voice_frames(bytes: &[u8]) -> Result<JsValue, JsValue> {
    let memo = parse_voice(bytes).map_err(|e| error(&CoreError::from(e)))?;
    let frames: Vec<&[u8]> = memo.frames().collect();
    // Each frame is at most 60 bytes.
    let lengths = frames.iter().map(|f| f.len() as u8).collect();
    to_js(&VoiceFrames {
        bitrate: memo.bitrate(),
        sample_rate: VOICE_SAMPLE_RATE,
        frame_us: VOICE_FRAME_US,
        duration_ms: memo.duration_ms(),
        lengths,
        frames: frames.concat(),
    })
}

#[wasm_bindgen]
impl QxpClient {
    /// How to show a received file of `kind` (from its manifest): the whole
    /// plaintext for an image, the first segment for video or audio. The
    /// claimed MIME type and name play no part.
    #[wasm_bindgen(js_name = renderDecision, unchecked_return_type = "RenderDecision")]
    pub fn render_decision(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "FileKind")] kind: JsValue,
        bytes: &[u8],
    ) -> Result<JsValue, JsValue> {
        let kind: FileKind = serde_wasm_bindgen::from_value(kind).map_err(|_| error(&CoreError::Invalid))?;
        to_js(&self.client.render_decision(kind, bytes))
    }

    /// Sends a file (and, for an image or a video, a preview of at most
    /// 15 344 bytes): resolves with the message id at once, before any
    /// upload. Then call `transferStep` until it returns false.
    #[wasm_bindgen(js_name = sendAttachment, unchecked_return_type = "MessageId")]
    pub fn send_attachment(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "OutgoingAttachment")] attachment: JsValue,
        bytes: Vec<u8>,
        thumbnail: Option<Vec<u8>>,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let attachment: OutgoingAttachment = from_js(attachment)?;
        let sent = self.client.send_attachment(id, attachment, bytes, thumbnail).map_err(|e| error(&e))?;
        to_js(&sent)
    }

    /// The next of our uploads whose bytes this session must read again, or
    /// `undefined`. Call it before the transfers, store the state, then pass
    /// every vault blob of `full`, then of `thumbnail`, in order, to
    /// `loadUploadPiece`; then ask again.
    #[wasm_bindgen(js_name = nextStalledUpload, unchecked_return_type = "StalledUpload | undefined")]
    pub fn next_stalled_upload(&mut self) -> Result<JsValue, JsValue> {
        self.client.next_stalled_upload().map_or(Ok(JsValue::UNDEFINED), |u| to_js(&u))
    }

    /// One vault blob of a stalled upload; `undefined` when the vault no
    /// longer has it (the upload is given up). Rejects `notFound` once the
    /// upload was cancelled or stopped: go on with the next one.
    #[wasm_bindgen(js_name = loadUploadPiece)]
    pub fn load_upload_piece(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MediaId")] media: String,
        piece: u32,
        blob: Option<Vec<u8>>,
    ) -> Result<(), JsValue> {
        let media = MediaId::from_text(&media).map_err(|e| error(&e))?;
        self.client.load_upload_piece(message(&id)?, media, piece, blob.as_deref()).map_err(|e| error(&e))
    }

    /// A tap on "Download" (or "Retry").
    #[wasm_bindgen(js_name = fetchAttachment)]
    pub fn fetch_attachment(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MediaPart")] part: JsValue,
    ) -> Result<(), JsValue> {
        let part: MediaPart = from_js(part)?;
        self.client.fetch_attachment(message(&id)?, part).map_err(|e| error(&e))
    }

    #[wasm_bindgen(js_name = cancelAttachment)]
    pub fn cancel_attachment(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] id: String,
    ) -> Result<(), JsValue> {
        self.client.cancel_attachment(message(&id)?).map_err(|e| error(&e))
    }

    /// Moves one chunk; resolves true while more work is ready. Drain
    /// `takeEvents` between calls for the progress.
    #[wasm_bindgen(js_name = transferStep)]
    pub async fn transfer_step(&mut self) -> Result<bool, JsValue> {
        self.client.transfer_step().await.map_err(|e| error(&e))
    }

    #[wasm_bindgen(js_name = attachmentState, unchecked_return_type = "AttachmentState")]
    pub fn attachment_state(
        &self,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] id: String,
    ) -> Result<JsValue, JsValue> {
        to_js(&self.client.attachment_state(message(&id)?).map_err(|e| error(&e))?)
    }

    /// The plaintext of piece `piece` of a `ready` part (or of a
    /// downloading one, below `stream.readable`) from its vault blob, in
    /// any order; pass `undefined` when the vault no longer has the blob
    /// (the part can then be fetched again). Rejects `notFound` for a piece
    /// not there yet: wait for the next `attachment` event.
    #[wasm_bindgen(js_name = openMediaPiece)]
    pub fn open_media_piece(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "MediaId")] id: String,
        piece: u32,
        blob: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, JsValue> {
        let id = MediaId::from_text(&id).map_err(|e| error(&e))?;
        let plain = self.client.open_media_piece(id, piece, blob.as_deref()).map_err(|e| error(&e))?;
        Ok(plain.to_vec())
    }

    /// Checks a `checking` part (an image or a voice memo, every chunk
    /// in): `blobs` are its vault blobs `0..pieces`, concatenated in order.
    /// The part then becomes `ready` or `failed`; send `exportMediaBlobs`
    /// to the vault afterwards. Rejects `notFound` when nothing waits for
    /// a check, `invalid` or `authFailed` for blobs that are not its pieces.
    #[wasm_bindgen(js_name = checkMedia)]
    pub fn check_media(&mut self, #[wasm_bindgen(unchecked_param_type = "MediaId")] id: String, blobs: &[u8]) -> Result<(), JsValue> {
        let id = MediaId::from_text(&id).map_err(|e| error(&e))?;
        self.client.check_media(id, blobs).map_err(|e| error(&e))
    }

    #[wasm_bindgen(js_name = exportMediaBlobs, unchecked_return_type = "MediaBlob[]")]
    pub fn export_media_blobs(&mut self) -> Result<JsValue, JsValue> {
        to_js(&self.client.export_media_blobs())
    }

    /// Call at start (before `connectFeed`) and on every change of
    /// `navigator.connection`.
    #[wasm_bindgen(js_name = setNetwork)]
    pub fn set_network(&mut self, #[wasm_bindgen(unchecked_param_type = "NetworkInfo")] network: JsValue) -> Result<(), JsValue> {
        let network: NetworkInfo = from_js(network)?;
        self.client.set_network(network);
        Ok(())
    }

    /// Empties the cache; delete the blobs `exportMediaBlobs` then lists.
    #[wasm_bindgen(js_name = wipeMediaCache)]
    pub fn wipe_media_cache(&mut self) {
        self.client.wipe_media_cache();
    }
}

//! Forwarding: a message sent again, as ours, to other
//! conversations under the mark "Forwarded". Errors are `QxpError`
//! (`{ error: ErrorCode }`).
//!
//! The mark is `flags.forwarded` of a text or a file in `MessageView`
//! (`content.flags?.forwarded`): show "Forwarded" above the bubble, for
//! our own forwards too. Nothing names the original, its author or its
//! conversation, and nothing counts forwards.
//!
//! A file is sealed and uploaded again for each conversation: read the
//! `ready` part's pieces with `openMediaPiece`, concatenate them and hand
//! them over; then call `transferStep` until it resolves false, as after
//! `sendAttachment`.

use qxp_core::client::forward::ForwardSource;
use qxp_core::model::{ConversationId, MessageId};
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;

use crate::api_typed::{error, to_js};
use crate::QxpClient;

fn message(text: &str) -> Result<MessageId, JsValue> {
    MessageId::from_text(text).map_err(|e| error(&e))
}

#[wasm_bindgen]
impl QxpClient {
    /// Whether a message can be forwarded and what `forwardMessage` needs
    /// for it: `{ file, thumbnail }`. `file`: its bytes are required and
    /// it goes to one-to-one conversations only; `thumbnail`: it has a
    /// preview, whose bytes may be given too. Rejects `notFound` (no such
    /// message, its time is over, a conversation we are no longer in) or
    /// `invalid` (not a text or a file: deleted, a poll, a timer line,
    /// unsupported content; or a view-once file): hide "Forward".
    #[wasm_bindgen(js_name = forwardInfo, unchecked_return_type = "ForwardInfo")]
    pub fn forward_info(&self, #[wasm_bindgen(unchecked_param_type = "MessageId")] id: String) -> Result<JsValue, JsValue> {
        to_js(&self.client.forward_info(message(&id)?).map_err(|e| error(&e))?)
    }

    /// Forwards one message to 1 to 8 distinct conversations; resolves
    /// with one `{ source, conversation, message }` per conversation, in
    /// the order given. For a file pass `bytes` (its whole plaintext) and,
    /// to keep its preview, `thumbnail`; for a text pass neither. To
    /// forward several messages, call it once per message, oldest first.
    ///
    /// Everything is checked before anything is sent. Rejects `invalid`
    /// (no target, a target twice, a message that cannot be forwarded, a
    /// file without bytes, bytes with a text, a preview for a file that
    /// has none), `tooLarge` (more than 8 targets, or more file copies
    /// than the 16 uploads that may run at once), `notFound` (the message,
    /// or a target that is not one of our conversations or a group we
    /// left), `unauthorized` (bytes that are not the file's), `blocked`,
    /// `conflict` (a locked group where we hold no role), `unsupported`
    /// (a file for a group).
    #[wasm_bindgen(js_name = forwardMessage, unchecked_return_type = "ForwardedMessage[]")]
    pub async fn forward_message(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "ConversationId[]")] targets: Vec<String>,
        bytes: Option<Vec<u8>>,
        thumbnail: Option<Vec<u8>>,
    ) -> Result<JsValue, JsValue> {
        let source = ForwardSource { message: message(&id)?, data: bytes, thumbnail };
        let targets: Vec<ConversationId> =
            targets.iter().map(|t| ConversationId::from_text(t)).collect::<Result<_, CoreError>>().map_err(|e| error(&e))?;
        to_js(&self.client.forward_message(source, &targets).await.map_err(|e| error(&e))?)
    }
}

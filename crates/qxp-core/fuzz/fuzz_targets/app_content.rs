#![no_main]
//! The plaintext of an MLS application message, as an authenticated but
//! hostile contact can write it: refused whole or recognized, never a
//! panic. A recognized message of a schema this client knows is the
//! canonical encoding of what was read, so it re-encodes to the same bytes.
use libfuzzer_sys::fuzz_target;
use prost::Message as _;
use qxp_core::content::{self, Body};
use qxp_core::model::AppContent;
use qxp_core::proto;

fuzz_target!(|data: &[u8]| {
    let Ok(incoming) = content::decode_unnamed(data) else {
        return;
    };
    let app = proto::AppMessage::decode(data).expect("a recognized message is Protobuf");
    if app.schema > proto::APP_SCHEMA {
        assert!(matches!(incoming.body, Body::Content(AppContent::Unsupported { .. })));
        return;
    }
    assert_eq!(app.encode_to_vec(), data, "only canonical encodings are recognized");
    assert_eq!(incoming.msg_id.as_bytes().as_slice(), app.msg_id.as_slice());
    if let Body::Content(AppContent::Text(text)) = &incoming.body {
        assert!(!text.body.is_empty() && text.body.len() <= content::MAX_TEXT_BYTES);
        assert_eq!(text.reply_to.is_some(), text.thread_root.is_some());
    }
});

#![no_main]
//! A text body of schema 2 (`proto::TextBody`) inside an otherwise valid
//! application message: refused or recognized, never a panic. A
//! recognized text has one encoding, so the encoder gives the input back,
//! and its references never name the message itself.
use libfuzzer_sys::fuzz_target;
use qxp_core::content::{self, Body};
use qxp_core::model::{AppContent, ContentType, MessageId};
use qxp_core::proto;

fuzz_target!(|data: &[u8]| {
    let id = MessageId::from_bytes([7; 16]);
    let app = content::app_message(ContentType::Text, 2, data.to_vec(), &id, 1, None, None);
    let Ok(incoming) = content::decode_unnamed(&proto::encode(&app)) else {
        return;
    };
    let Body::Content(AppContent::Text(text)) = incoming.body else {
        panic!("a known type and schema decoded as {:?}", incoming.body);
    };
    assert!(!text.body.is_empty() && text.body.len() <= content::MAX_TEXT_BYTES);
    assert_eq!(text.reply_to.is_some(), text.thread_root.is_some());
    assert!(text.reply_to != Some(id) && text.thread_root != Some(id));
    assert_eq!(content::text_body(&text), data, "one encoding per text");
});

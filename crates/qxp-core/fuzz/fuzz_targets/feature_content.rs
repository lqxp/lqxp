#![no_main]
//! Bodies of the feature types (pins, link previews, checklists, events,
//! shared notes, whiteboards, marked texts and files) as a hostile
//! contact can write them: refused or read, never a panic, and what is
//! read encodes back to the same body (one encoding per content).
use libfuzzer_sys::fuzz_target;
use qxp_core::content::{self, Body};
use qxp_core::model::{AppContent, ContentType, MessageId};
use qxp_core::proto;

const TYPES: [ContentType; 8] = [
    ContentType::Text,
    ContentType::Attachment,
    ContentType::Pin,
    ContentType::LinkPreview,
    ContentType::Checklist,
    ContentType::Event,
    ContentType::SharedNote,
    ContentType::WhiteboardOp,
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else { return };
    let t = TYPES[usize::from(selector) % TYPES.len()];
    // Text: schemas 2 and 3; attachment: 1 and 2; the others: 1 and an
    // unknown 2.
    let high = u16::from(selector & 0x80 != 0);
    let schema = if t == ContentType::Text { 2 + high } else { 1 + high };
    let id = MessageId::from_bytes([9; 16]);
    let bytes = proto::encode(&content::app_message(t, schema, body.to_vec(), &id, 1, None, None));
    let Ok(incoming) = content::decode_unnamed(&bytes) else { return };
    match incoming.body {
        Body::Content(AppContent::Unsupported { .. }) | Body::Attachment(_) => {}
        Body::Content(c) => {
            let (t2, schema2, body2) = content::encode_content(&c, id).expect("what was read can be sent");
            assert_eq!((t2, schema2, body2.as_slice()), (t, schema, body));
            assert_eq!(content::decode_stored(t.code(), schema, body, id), Some(c));
        }
        other => panic!("{other:?}"),
    }
});

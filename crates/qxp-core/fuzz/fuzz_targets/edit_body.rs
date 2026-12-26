#![no_main]
//! An edit body (`proto::EditBody`, schema 1) inside an otherwise valid
//! application message: refused or recognized, never a panic. A
//! recognized edit has one encoding, names a message other than itself
//! and carries a text within the bound.
use libfuzzer_sys::fuzz_target;
use qxp_core::content::{self, Body};
use qxp_core::model::{AppContent, ContentType, MessageId};
use qxp_core::proto;

fuzz_target!(|data: &[u8]| {
    let id = MessageId::from_bytes([7; 16]);
    let app = content::app_message(ContentType::Edit, 1, data.to_vec(), &id, 1, None, None);
    let Ok(incoming) = content::decode_unnamed(&proto::encode(&app)) else {
        return;
    };
    let Body::Content(AppContent::Edit(edit)) = incoming.body else {
        panic!("a known type and schema decoded as {:?}", incoming.body);
    };
    assert!(!edit.body.is_empty() && edit.body.len() <= content::MAX_TEXT_BYTES);
    assert_ne!(edit.target, id);
    assert_eq!(content::edit_body(&edit), data, "one encoding per edit");
});

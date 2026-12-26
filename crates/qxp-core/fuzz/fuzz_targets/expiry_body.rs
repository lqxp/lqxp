#![no_main]
//! A timer change body (`proto::ExpiryChangeBody`, schema 1) inside an
//! otherwise valid application message: refused or recognized, never a
//! panic. A recognized change carries a listed timer and has one
//! encoding.
use libfuzzer_sys::fuzz_target;
use qxp_core::content::{self, Body};
use qxp_core::model::{AppContent, ContentType, ExpiryTimer, MessageId};
use qxp_core::proto;

fuzz_target!(|data: &[u8]| {
    let id = MessageId::from_bytes([7; 16]);
    let app = content::app_message(ContentType::ExpiryChange, 1, data.to_vec(), &id, 1, None, None);
    let Ok(incoming) = content::decode_unnamed(&proto::encode(&app)) else {
        return;
    };
    let Body::Content(AppContent::ExpiryChange(change)) = incoming.body else {
        panic!("a known type and schema decoded as {:?}", incoming.body);
    };
    assert!(ExpiryTimer::ALL.contains(&change.timer));
    assert_eq!(content::expiry_change_body(&change), data, "one encoding per change");
});

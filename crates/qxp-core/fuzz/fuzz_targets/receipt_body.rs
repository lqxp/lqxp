#![no_main]
//! A receipt body (`proto::ReceiptBody`, schema 2) inside an otherwise
//! valid application message: refused or recognized, never a panic. A
//! recognized receipt has one encoding, says something, and names
//! messages other than itself.
use libfuzzer_sys::fuzz_target;
use qxp_core::content::{self, Body, RECEIPT_SCHEMA};
use qxp_core::model::{AppContent, ContentType, MessageId};
use qxp_core::proto;

fuzz_target!(|data: &[u8]| {
    let id = MessageId::from_bytes([7; 16]);
    let app = content::app_message(ContentType::ReadReceipt, RECEIPT_SCHEMA, data.to_vec(), &id, 1, None, None);
    let Ok(incoming) = content::decode_unnamed(&proto::encode(&app)) else {
        return;
    };
    let Body::Content(AppContent::Receipt(receipt)) = incoming.body else {
        panic!("a known type and schema decoded as {:?}", incoming.body);
    };
    assert!(receipt.delivered.is_some() || receipt.read.is_some());
    assert!(receipt.delivered != Some(id) && receipt.read != Some(id));
    assert_eq!(content::receipt_body(&receipt), data, "one encoding per receipt");
});

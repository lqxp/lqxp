#![no_main]
//! A reaction body (`proto::ReactionBody`, schema 1) inside an otherwise
//! valid application message: refused or recognized, never a panic. A
//! recognized reaction has one encoding, names a message other than
//! itself and carries one emoji of the allow-list.
use libfuzzer_sys::fuzz_target;
use qxp_core::content::{self, Body};
use qxp_core::model::{AppContent, ContentType, Emoji, MessageId, MAX_EMOJI_BYTES};
use qxp_core::proto;

fuzz_target!(|data: &[u8]| {
    let id = MessageId::from_bytes([7; 16]);
    let app = content::app_message(ContentType::Reaction, 1, data.to_vec(), &id, 1, None, None);
    let Ok(incoming) = content::decode_unnamed(&proto::encode(&app)) else {
        return;
    };
    let Body::Content(AppContent::Reaction(reaction)) = incoming.body else {
        panic!("a known type and schema decoded as {:?}", incoming.body);
    };
    let emoji = reaction.emoji.as_str();
    assert!(emoji.len() <= MAX_EMOJI_BYTES);
    assert!(Emoji::listed().binary_search(&emoji).is_ok());
    assert_ne!(reaction.target, id);
    assert_eq!(content::reaction_body(&reaction), data, "one encoding per reaction");
});

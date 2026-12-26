#![no_main]
//! A profile body (`proto::ProfileBody`, schema 1) inside an otherwise
//! valid application message: refused or recognized, never a panic. A
//! recognized profile has one encoding, a name of 1 to 64 characters,
//! every field within its bound and never an invisible status. The same
//! bytes as a second profile message: at most 32 blocks, one encoding.
use libfuzzer_sys::fuzz_target;
use qxp_core::content::{self, Body};
use qxp_core::model::{AppContent, ContentType, MessageId, StatusKind, MAX_BIO_BYTES, MAX_PROFILE_BLOCKS, MAX_PRONOUNS_BYTES, MAX_STATUS_MS, MAX_STATUS_TEXT_BYTES};
use qxp_core::proto;

fuzz_target!(|data: &[u8]| {
    let id = MessageId::from_bytes([7; 16]);
    let extra = content::app_message(ContentType::ProfileExtra, 1, data.to_vec(), &id, 1, None, None);
    if let Ok(incoming) = content::decode_unnamed(&proto::encode(&extra)) {
        let Body::Content(AppContent::ProfileExtra(page)) = incoming.body else {
            panic!("a known type and schema decoded as {:?}", incoming.body);
        };
        assert!(page.blocks.len() <= MAX_PROFILE_BLOCKS);
        assert_eq!(content::profile_extra_body(&page), data, "one encoding per page");
    }
    let app = content::app_message(ContentType::Profile, 1, data.to_vec(), &id, 1, None, None);
    let Ok(incoming) = content::decode_unnamed(&proto::encode(&app)) else {
        return;
    };
    let Body::Content(AppContent::Profile(profile)) = incoming.body else {
        panic!("a known type and schema decoded as {:?}", incoming.body);
    };
    assert!((1..=64).contains(&profile.display_name.chars().count()));
    assert!(profile.bio.as_ref().is_none_or(|b| !b.is_empty() && b.len() <= MAX_BIO_BYTES));
    assert!(profile.pronouns.as_ref().is_none_or(|p| !p.is_empty() && p.len() <= MAX_PRONOUNS_BYTES));
    if let Some(status) = &profile.status {
        assert_ne!(status.kind, StatusKind::Invisible);
        assert!(status.text.as_ref().is_none_or(|t| !t.is_empty() && t.len() <= MAX_STATUS_TEXT_BYTES));
        assert!(status.lifetime_ms.is_none_or(|l| l > 0 && l <= MAX_STATUS_MS && l % 1_000 == 0));
    }
    // A status kind of a later version is no status: that field alone is not given back.
    let mut wire: proto::ProfileBody = proto::decode(data).expect("a recognized body decodes");
    if wire.status.as_ref().is_some_and(|s| s.kind >= 6) {
        assert!(profile.status.is_none());
        wire.status = None;
    }
    assert_eq!(content::profile_body(&profile), proto::encode(&wire), "one encoding per profile");
});

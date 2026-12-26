//! The core, not the UI, enforces the bounds of the profile fields and of
//! the banner: each refusal changes nothing and plans nothing.

#![allow(clippy::unwrap_used)]

use super::bench::client;
use crate::attachment::pack_voice;
use crate::household::sync::latest::Extent;
use crate::model::{
    ConversationSettings, NamedLink, Profile, ProfileBlock, ProfileContent, ProfileExtraContent, ProfileLink, ProfileSharing, Status, StatusKind, VoiceBitrate,
    MAX_PROFILE_BLOCKS, PICTURE_SHAPES, PROFILE_LAYOUTS, VOICE_HELLO_WAVES,
};
use crate::CoreError;

const GOOD_WEBP: &[u8] = include_bytes!("../../tests/data/media/meta.webp");
const PNG: &[u8] = include_bytes!("../../tests/data/media/meta.png");

const WIDE: &[u8] = include_bytes!("../../tests/data/media/banner-1025x512.webp");
const TALL: &[u8] = include_bytes!("../../tests/data/media/banner-1024x513.webp");
const EXACT: &[u8] = include_bytes!("../../tests/data/media/banner-1024x512.webp");

fn named() -> Profile {
    Profile { display_name: "Alice".into(), ..Profile::default() }
}

fn link(i: usize) -> NamedLink {
    NamedLink { url: ProfileLink::parse(&format!("https://example.org/{i}")).unwrap(), name: None }
}

fn page(blocks: Vec<ProfileBlock>) -> Profile {
    Profile { blocks, ..named() }
}

/// A page with one link of this name.
fn linked(name: &str) -> Profile {
    page(vec![ProfileBlock::Links { links: vec![NamedLink { name: Some(name.into()), ..link(0) }] }])
}

/// A memo of `frames` frames of 20 ms.
fn memo(frames: usize) -> Vec<u8> {
    pack_voice(VoiceBitrate::Kbps24, &vec![0xfc; frames * 60], &vec![60; frames]).unwrap()
}

#[test]
fn a_fifth_link_is_refused_and_four_are_kept() {
    let mut c = client().unwrap();
    let links = |n: usize| page(vec![ProfileBlock::Links { links: (0..n).map(link).collect() }]);
    assert_eq!(c.set_profile(links(5)), Err(CoreError::TooLarge));
    assert_eq!(c.set_profile(links(0)), Err(CoreError::Invalid));
    assert!(c.profile().blocks.is_empty());
    c.set_profile(links(4)).unwrap();
    assert_eq!(c.profile(), links(4));
}

#[test]
fn a_link_that_is_not_plain_https_never_becomes_a_profile() {
    // What crosses WASM and FFI is JSON: the type itself refuses these.
    for bad in ["http://example.org", "https://bank.example@evil.example/", "javascript:alert(1)", "https://example.org/\u{202e}x"] {
        let json = serde_json::json!({ "displayName": "Alice", "blocks": [{ "kind": "links", "links": [{ "url": bad }] }] });
        assert!(serde_json::from_value::<Profile>(json).is_err(), "{bad}");
    }
    let long = format!("https://example.org/{}", "a".repeat(120));
    let json = serde_json::json!({ "displayName": "Alice", "blocks": [{ "kind": "links", "links": [{ "url": long }] }] });
    assert!(serde_json::from_value::<Profile>(json).is_err());
}

#[test]
fn text_fields_over_their_bound_are_refused() {
    let mut c = client().unwrap();
    for p in [
        Profile { bio: Some("b".repeat(191)), ..named() },
        Profile { pronouns: Some("p".repeat(33)), ..named() },
        Profile { status: Some(Status { kind: StatusKind::Idle, text: Some("s".repeat(65)), expires_at_ms: None }), ..named() },
    ] {
        assert_eq!(c.set_profile(p), Err(CoreError::TooLarge));
    }
    assert_eq!(c.profile().display_name, "");
    c.set_profile(Profile { bio: Some("b".repeat(190)), ..named() }).unwrap();
}

#[test]
fn a_banner_must_be_a_small_webp() {
    let mut c = client().unwrap();
    assert_eq!(c.set_banner(Some(PNG.to_vec())), Err(CoreError::Invalid));
    assert_eq!(c.set_banner(Some(b"not an image".to_vec())).unwrap_err(), CoreError::Unsupported);
    assert_eq!(c.set_banner(Some(WIDE.to_vec())), Err(CoreError::TooLarge));
    assert_eq!(c.set_banner(Some(TALL.to_vec())), Err(CoreError::TooLarge));
    assert_eq!(c.banner(), None);
    c.set_banner(Some(EXACT.to_vec())).unwrap();
    assert!(c.banner().is_some());
    c.set_banner(None).unwrap();
    assert_eq!(c.banner(), None);
    // The sample WebP of the tests is a valid banner too.
    c.set_banner(Some(GOOD_WEBP.to_vec())).unwrap();
}

#[test]
fn a_page_keeps_its_order_and_its_bounds() {
    let mut c = client().unwrap();
    let unknown = |code: u32, len: usize| ProfileBlock::Unknown { code, data: vec![1; len] };
    let ordered = page(vec![ProfileBlock::Kers, unknown(900, 3), ProfileBlock::Badges, unknown(900, 3), ProfileBlock::Friends]);
    c.set_profile(ordered.clone()).unwrap();
    assert_eq!(c.profile(), ordered);
    for (blocks, why) in [
        (vec![ProfileBlock::Badges, ProfileBlock::Kers, ProfileBlock::Badges], CoreError::Invalid),
        // A known kind passed off as an unknown one, and kind zero.
        (vec![unknown(1, 3)], CoreError::Invalid),
        (vec![unknown(0, 0)], CoreError::Invalid),
        (vec![unknown(900, 0); MAX_PROFILE_BLOCKS + 1], CoreError::TooLarge),
        (vec![unknown(900, 1_300)], CoreError::TooLarge),
    ] {
        assert_eq!(c.set_profile(page(blocks)), Err(why));
        assert_eq!(c.profile(), ordered);
    }
    c.set_profile(page(vec![unknown(900, 0); MAX_PROFILE_BLOCKS])).unwrap();
}

/// This version draws the pile for an arrangement of a later one, and
/// keeps its number through an edit, a backup and an interface that does
/// not know the field.
#[test]
fn an_arrangement_of_a_later_version_survives_an_edit() {
    let later = PROFILE_LAYOUTS + 6;
    let mut c = client().unwrap();
    // Nobody picks here what this version cannot draw.
    assert_eq!(c.set_profile(Profile { layout: Some(later), ..named() }), Err(CoreError::Invalid));
    c.set_profile(page(vec![ProfileBlock::Badges])).unwrap();
    c.state.ext.profile.layout = Some(later);
    c.set_profile(Profile { bio: Some("edited here".into()), ..c.profile() }).unwrap();
    assert_eq!(c.profile().layout, Some(later));
    c.set_profile(page(vec![ProfileBlock::Kers])).unwrap();
    assert_eq!(c.profile().layout, Some(later), "a field left out changes nothing");

    let mut restored = client().unwrap();
    restored.take_own_profile("Alice", &c.backup_profile());
    restored.take_latest(Extent::Changes, c.latest_entries(false).unwrap());
    assert_eq!(restored.profile(), c.profile());

    c.set_profile(Profile { layout: Some(0), ..named() }).unwrap();
    assert_eq!(c.profile().layout, None, "the pile, chosen");
}

/// Everybody who gets more than the name gets the shape of the picture; a
/// number of a later version is the default on the screen and stays.
#[test]
fn the_shape_of_the_picture_is_shared_and_restored() {
    let mut c = client().unwrap();
    let conversation = c.bench_conversation(1).unwrap().conversation;
    let id = conversation.to_text();
    let shaped = |shape: u32| Profile { picture_shape: Some(shape), ..named() };
    for shape in 1..PICTURE_SHAPES {
        c.set_profile(shaped(shape)).unwrap();
        assert_eq!((c.profile().picture_shape, c.shared_profile(&id).1.picture_shape), (Some(shape), shape));
    }
    assert_eq!(c.set_profile(shaped(PICTURE_SHAPES)), Err(CoreError::Invalid));
    let mut restored = client().unwrap();
    restored.take_own_profile("Alice", &c.backup_profile());
    restored.take_latest(Extent::Changes, c.latest_entries(false).unwrap());
    assert_eq!(restored.profile().picture_shape, Some(PICTURE_SHAPES - 1));
    let settings = c.conversation_settings(conversation).unwrap();
    c.set_conversation_settings(conversation, ConversationSettings { profile: ProfileSharing::NameOnly, ..settings }).unwrap();
    assert_eq!(c.shared_profile(&id).1, ProfileExtraContent::default());
    c.set_profile(shaped(0)).unwrap();
    assert_eq!(c.profile().picture_shape, None, "the default, chosen");

    c.state.ext.profile.picture_shape = Some(77);
    c.set_profile(Profile { bio: Some("edited here".into()), ..named() }).unwrap();
    assert_eq!(c.profile().picture_shape, Some(77));
    c.apply_peer_profile(&id, 1, 0, ProfileContent { display_name: "Bob".into(), ..ProfileContent::default() });
    for (n, (sent, shown)) in [(77, None), (3, Some(3)), (0, None)].into_iter().enumerate() {
        c.apply_peer_profile_extra(&id, 2 + n as u64, ProfileExtraContent { picture_shape: sent, ..ProfileExtraContent::default() });
        assert_eq!(c.contact_profile(conversation).unwrap().picture_shape, shown, "{sent}");
    }
}

/// The links of a backup or a transfer written before the page had blocks.
#[test]
fn the_links_of_an_old_backup_become_a_block() {
    let links = ["https://example.org/0", "http://example.org", "https://example.org/1"].map(str::to_owned).to_vec();
    let mut restored = client().unwrap();
    restored.take_own_profile("Alice", &crate::backup::BackupProfile { bio: Some("bio".into()), links, ..Default::default() });
    let p = restored.profile();
    assert_eq!((p.bio.as_deref(), p.blocks), (Some("bio"), vec![ProfileBlock::Links { links: vec![link(0), link(1)] }]));
}

/// Names that read like the address of another site: refused from the
/// user, dropped from a contact.
const LOOKALIKES: &[&str] = &[
    "bank.example",
    "Log in at bank.example now",
    "https://bank.example/login",
    "https://localhost",
    "BANK.EXAMPLE.",
    "bank\u{2024}example",
    "bank\u{ff0e}example",
    "bank\u{3002}example",
    "bank.\u{200b}example",
    "ba\u{ad}nk.example",
    "b\u{430}nk.example",
    "bank.example.org",
    "example.org.evil",
    "me@bank.example",
];

#[test]
fn a_link_name_never_reads_like_another_address() {
    let mut c = client().unwrap();
    for bad in LOOKALIKES {
        assert_eq!(c.set_profile(linked(bad)), Err(CoreError::Invalid), "{bad:?}");
    }
    assert_eq!(c.set_profile(linked(&"n".repeat(81))), Err(CoreError::TooLarge));
    let name = |c: &super::Client| match &c.profile().blocks[..] {
        [ProfileBlock::Links { links }] => links[0].name.clone(),
        other => panic!("{other:?}"),
    };
    for good in ["My site", "example.org", "www.Example.org", "https://example.org/", "v2.0", "J. R. R. Tolkien", "3.14", "Wait... what", "\u{645}\u{648}\u{642}\u{639}\u{64a}"] {
        c.set_profile(linked(good)).unwrap();
        assert_eq!(name(&c).as_deref(), Some(good));
    }
    // Direction marks go; a name of which nothing shows is no name.
    c.set_profile(linked("\u{202e}etis yM\u{61c}")).unwrap();
    assert_eq!(name(&c).as_deref(), Some("etis yM"));
    for blank in ["", " ", "\u{200b}\u{2060}", "\u{3164}", "\u{2800}"] {
        c.set_profile(linked(blank)).unwrap();
        assert_eq!(name(&c), None, "{blank:?}");
    }
}

#[test]
fn a_contacts_link_loses_a_name_that_lies() {
    let mut c = client().unwrap();
    c.apply_peer_profile("bob", 1, 0, ProfileContent { display_name: "Bob".into(), ..ProfileContent::default() });
    for (i, bad) in LOOKALIKES.iter().chain(&["\u{202e}elpmaxe.knab \u{200b}bank.example", "\u{3164}"]).enumerate() {
        let blocks = linked(bad).blocks;
        c.apply_peer_profile_extra("bob", 2 + i as u64, ProfileExtraContent { blocks, ..ProfileExtraContent::default() });
        assert_eq!(c.state.ext.peer_profiles[0].fields.blocks, [ProfileBlock::Links { links: vec![link(0)] }], "{bad:?}");
    }
}

#[test]
fn a_voice_hello_is_a_short_memo_and_leaves_with_its_block() {
    let mut c = client().unwrap();
    c.set_profile(page(vec![ProfileBlock::Badges])).unwrap();
    let waves = vec![9; VOICE_HELLO_WAVES];
    let mut cut = memo(50);
    cut.pop();
    for (bytes, waveform, why) in [
        (GOOD_WEBP.to_vec(), waves.clone(), CoreError::Invalid),
        (b"OggS not a memo".to_vec(), waves.clone(), CoreError::Invalid),
        (Vec::new(), waves.clone(), CoreError::Invalid),
        (cut, waves.clone(), CoreError::Invalid),
        (memo(50), vec![9; VOICE_HELLO_WAVES - 1], CoreError::Invalid),
        (memo(751), waves.clone(), CoreError::TooLarge),
    ] {
        assert_eq!(c.set_voice_hello(Some((bytes, waveform))), Err(why));
        assert_eq!((c.voice_hello(), c.profile().blocks.len()), (None, 1));
    }
    // The longest one is the size told to the interface, and one object.
    let longest = memo(750);
    assert_eq!(longest.len(), 45_772);
    c.set_voice_hello(Some((longest.clone(), waves.clone()))).unwrap();
    assert_eq!(c.voice_hello(), Some(longest));
    let ProfileBlock::Voice { hello: Some(hello) } = c.profile().blocks[1].clone() else { panic!() };
    assert_eq!((hello.duration_ms, hello.waveform, hello.media), (15_000, waves.clone(), None));
    // Moved, it stays; its block taken out, the recording goes.
    let moved = page(vec![ProfileBlock::Voice { hello: None }, ProfileBlock::Badges]);
    c.set_profile(moved).unwrap();
    assert!(c.voice_hello().is_some());
    c.set_profile(page(vec![ProfileBlock::Badges])).unwrap();
    assert_eq!(c.voice_hello(), None);
    c.set_voice_hello(Some((memo(50), waves))).unwrap();
    c.set_voice_hello(None).unwrap();
    assert_eq!((c.voice_hello(), c.profile().blocks), (None, vec![ProfileBlock::Badges]));
}

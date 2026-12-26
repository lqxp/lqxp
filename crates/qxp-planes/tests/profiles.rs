//! Profiles and the manual status (PRE) on the real planes: a
//! profile reaches each contact as much as its sharing allows, at its own
//! random time; a status clears on both sides at its expiry without a
//! message; forged, oversized and badge-carrying profiles change nothing,
//! and a contact that is blocked or removed changes nothing either. The
//! server stores nothing about profiles beyond ordinary deposits.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::Duration;

use common::{pair, received, send, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::{Client, ClientEvent};
use qxp_core::model::{
    ContactProfile, ContentType, ConversationId, ConversationSettings, NamedLink, Profile, ProfileBlock, ProfileLink, ProfileSharing,
    SeedColor, Status, StatusKind, TimeZone, VoiceBitrate, VOICE_HELLO_WAVES,
};
use qxp_core::proto;

fn conversation(contact: &str) -> ConversationId {
    ConversationId::from_text(contact).unwrap()
}

fn shared(client: &Client, contact: &str) -> ContactProfile {
    client.contact_profile(conversation(contact)).unwrap()
}

fn alice_profile(status: Option<Status>) -> Profile {
    Profile {
        display_name: "Alice Martin".into(),
        bio: Some("Climbs on weekends.\nReplies in the evening.".into()),
        pronouns: Some("she/her".into()),
        accent: SeedColor::new(0x00_6a_6a),
        status,
        blocks: Vec::new(),
        layout: None,
        picture_shape: None,
    }
}

/// One block of each kind, the links at their bounds.
fn every_block() -> Vec<ProfileBlock> {
    let link = |i: usize| NamedLink { url: ProfileLink::parse(&format!("https://{i}.example/{}", "x".repeat(100))).unwrap(), name: Some("n".repeat(80)) };
    vec![
        ProfileBlock::Links { links: (0..4).map(link).collect() },
        ProfileBlock::Voice { hello: None },
        ProfileBlock::TimeZone { zone: TimeZone::parse("America/Argentina/ComodRivadavia").unwrap() },
        ProfileBlock::Friends,
        ProfileBlock::Kers,
        ProfileBlock::Badges,
    ]
}

/// A memo of `frames` frames of 20 ms.
fn hello_memo(frames: usize) -> Vec<u8> {
    qxp_core::attachment::pack_voice(VoiceBitrate::Kbps24, &vec![0xfc; frames * 60], &vec![60; frames]).unwrap()
}

/// Runs both sides until `done` holds (60 s at most).
async fn run_until(a: &mut common::Peer, b: &mut common::Peer, what: &str, done: impl Fn(&Client, &Client) -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !done(&a.client, &b.client) {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for: {what}");
        for side in [&mut *a, &mut *b] {
            let _ = side.client.maintenance().await;
            let _ = side.client.sync_feed(&mut side.feed, 100).await;
        }
    }
}

/// A voice hello is announced with its length and heights, fetched when
/// played, kept through the weekly renewal like a picture, and gone with
/// its block. An object that is not the recording announced is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voice_hello_is_fetched_when_played() {
    use qxp_core::attachment::Upload;
    use qxp_core::CoreError;
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let on_b = conversation(&b.contact);
    a.client.set_profile(alice_profile(None)).unwrap();
    a.client.set_voice_hello(Some((hello_memo(50), vec![9; VOICE_HELLO_WAVES]))).unwrap();
    a.client.set_avatar(Some(include_bytes!("../../qxp-core/tests/data/media/meta.webp").to_vec())).unwrap();
    let contact = b.contact.clone();
    let hello = |c: &Client| match shared(c, &contact).blocks.first() {
        Some(ProfileBlock::Voice { hello: Some(h) }) => Some(h.clone()),
        _ => None,
    };
    run_until(&mut a, &mut b, "bob sees the hello and the avatar", |_, b| hello(b).is_some() && shared(b, &contact).avatar.is_some()).await;
    let seen = hello(&b.client).unwrap();
    assert_eq!((seen.duration_ms, seen.waveform.len(), seen.media), (1_000, VOICE_HELLO_WAVES, None), "nothing fetched before it is played");
    let media = b.client.fetch_voice_hello(on_b).await.unwrap();
    assert_eq!(hello(&b.client).unwrap().media, Some(media));
    assert_eq!(b.client.fetch_voice_hello(on_b).await.unwrap(), media);

    // Who is no contact, or has no hello, has nothing to fetch.
    let stranger = ConversationId::from_bytes([9; 16]);
    assert_eq!(b.client.fetch_voice_hello(stranger).await, Err(CoreError::NotFound));
    assert_eq!(a.client.fetch_voice_hello(conversation(&a.contact)).await, Err(CoreError::NotFound));

    // The renewed objects are the same files: nothing is fetched again.
    let avatar = shared(&b.client, &b.contact).avatar;
    let manifests = |c: &Client| {
        let p = &c.state().ext.peer_profiles[0];
        (p.avatar.clone(), p.voice.as_ref().map(|v| v.manifest.clone()))
    };
    let before = manifests(&b.client);
    assert!(a.client.renew_own_images_now());
    run_until(&mut a, &mut b, "the renewed objects are announced", |_, b| {
        let now = manifests(b);
        now.0 != before.0 && now.1 != before.1
    })
    .await;
    assert_eq!((shared(&b.client, &b.contact).avatar, hello(&b.client).unwrap().media), (avatar, Some(media)));

    // Forged: a picture announced as a recording, then a true recording
    // with another length.
    let manifest = |upload: &[u8]| Upload::decode(upload).unwrap().manifest().encode().to_vec();
    let mut picture = manifest(&a.client.state().ext.avatar.as_ref().unwrap().upload);
    let mime = picture.windows(10).position(|w| w == b"image/webp").unwrap();
    picture[mime..mime + 10].copy_from_slice(b"audio/opus");
    let recording = manifest(&a.client.state().ext.voice_hello.as_ref().unwrap().upload);
    for (manifest, duration_ms) in [(picture, 1_000), (recording, 2_000)] {
        let block = proto::VoiceBlockMsg { manifest, duration_ms, waveform: vec![200; VOICE_HELLO_WAVES] };
        let blocks = vec![proto::ProfileBlockMsg { kind: 2, content: proto::encode(&block) }];
        // Another file for the cache, so that the kept one is not served.
        let gone = proto::ProfileExtraBody::default();
        a.client.send_content(&a.contact, ContentType::ProfileExtra.code(), 1, proto::encode(&gone)).await.unwrap();
        a.client.send_content(&a.contact, ContentType::ProfileExtra.code(), 1, proto::encode(&proto::ProfileExtraBody { blocks, ..gone })).await.unwrap();
        sync_until(&mut b.client, &mut b.feed, "bob sees the forged hello", |c| hello(c).is_some_and(|h| h.waveform[0] == 200 && h.duration_ms == duration_ms)).await;
        assert_eq!(b.client.fetch_voice_hello(on_b).await, Err(CoreError::Invalid));
        assert_eq!(hello(&b.client).unwrap().media, None);
    }

    a.client.set_profile(alice_profile(None)).unwrap();
    run_until(&mut a, &mut b, "the hello leaves with its block", |_, b| shared(b, &contact).blocks.is_empty()).await;
    assert_eq!(b.client.fetch_voice_hello(on_b).await, Err(CoreError::NotFound));
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// One object of the Poste is read 64 times at most: with more contacts
/// than that, the last one still gets the picture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sixty_fifth_contact_gets_the_picture() {
    let planes = Planes::start(Options { tokens_per_minute: 100_000, ..Options::default() }).await;
    let new = || Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut alice = new();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    let mut contacts = Vec::new();
    for i in 0..65 {
        let mut c = new();
        c.register(&format!("contact{i}"), "a long enough password", "Contact").await.unwrap();
        let mut feed = c.connect_feed().await.unwrap();
        let link = c.create_invite().await.unwrap();
        // Refills the tokens the invitations take; it looks at every contact,
        // so not each time.
        if i % 8 == 0 {
            let _ = alice.maintenance().await;
        }
        alice.accept_invite(&link).await.unwrap();
        sync_until(&mut c, &mut feed, "alice joins", |c| !c.contacts().is_empty()).await;
        let contact = c.contacts()[0].id.clone();
        feed.close().await;
        contacts.push((c, contact));
    }
    alice.set_profile(alice_profile(None)).unwrap();
    alice.set_avatar(Some(include_bytes!("../../qxp-core/tests/data/media/meta.webp").to_vec())).unwrap();
    // As long as `sync_until`: two messages to each of 65 contacts.
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    let mut feed = alice.connect_feed().await.unwrap();
    while !alice.own_images_put() || !alice.state().ext.profile_due.is_empty() || alice.diagnostics().pending_deposits > 0 {
        let round = alice.maintenance().await;
        let _ = alice.sync_feed(&mut feed, 100).await;
        let left = (alice.own_images_put(), alice.state().ext.profile_due.len(), alice.diagnostics().pending_deposits);
        assert!(std::time::Instant::now() < deadline, "put, profiles and deposits left: {left:?}, last round {round:?}");
    }
    feed.close().await;
    let mut without = Vec::new();
    for (i, (c, contact)) in contacts.iter_mut().enumerate() {
        let mut feed = c.connect_feed().await.unwrap();
        sync_until(c, &mut feed, "the address of the picture", |c| c.state().ext.peer_profiles.iter().any(|p| p.avatar.is_some())).await;
        for _ in 0..3 {
            let _ = c.maintenance().await;
        }
        if shared(c, contact).avatar.is_none() {
            without.push(i + 1);
        }
        feed.close().await;
    }
    assert_eq!(without, [0; 0], "contacts without the picture");
    planes.cleanup().await;
}

/// A page of a later version: its unknown block and arrangement are kept
/// and not shown, the rest is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_of_a_later_version_shows_as_the_pile() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    a.client.set_profile(alice_profile(None)).unwrap();
    let _ = a.client.maintenance().await;
    let block = |kind: u32, content: &[u8]| proto::ProfileBlockMsg { kind, content: content.to_vec() };
    let body = proto::ProfileExtraBody { blocks: vec![block(6, b""), block(900, b"later"), block(4, b"")], layout: 7, ..Default::default() };
    a.client.send_content(&a.contact, ContentType::ProfileExtra.code(), 1, proto::encode(&body)).await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "bob sees the page", |c| !shared(c, &b.contact).blocks.is_empty()).await;
    let seen = shared(&b.client, &b.contact);
    assert_eq!((seen.blocks, seen.layout), (vec![ProfileBlock::Badges, ProfileBlock::Friends], None));
    let kept = &b.client.state().ext.peer_profiles[0].fields;
    assert_eq!((kept.blocks.len(), kept.layout), (3, Some(7)));
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profiles_reach_each_contact_as_far_as_sharing_allows() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("carol", "carol long password", "Carol").await.unwrap();
    let mut c_feed = c.connect_feed().await.unwrap();
    let link = c.create_invite().await.unwrap();
    let a_with_c = a.client.accept_invite(&link).await.unwrap();
    sync_until(&mut c, &mut c_feed, "carol joins", |cl| !cl.contacts().is_empty()).await;
    let c_contact = c.contacts()[0].id.clone();

    let name_only = ConversationSettings { profile: ProfileSharing::NameOnly, ..ConversationSettings::default() };
    a.client.set_conversation_settings(conversation(&a_with_c), name_only).unwrap();
    let hour = 3_600_000;
    let expires = qxp_planes::now_ms() + hour;
    let busy = Status { kind: StatusKind::DoNotDisturb, text: Some("at the crag".into()), expires_at_ms: Some(expires) };
    a.client.set_profile(alice_profile(Some(busy.clone()))).unwrap();
    assert_eq!(a.client.profile(), alice_profile(Some(busy)));
    // One plan per contact, nothing sent before maintenance.
    assert_eq!(a.client.state().ext.profile_due.len(), 2);
    let _ = a.client.maintenance().await;
    assert!(a.client.state().ext.profile_due.is_empty());

    b.client.drain_events();
    sync_until(&mut b.client, &mut b.feed, "bob gets the profile", |cl| shared(cl, &b.contact).bio.is_some()).await;
    let on_b = shared(&b.client, &b.contact);
    let mine = alice_profile(None);
    assert_eq!(
        (on_b.display_name.as_str(), on_b.bio.as_deref(), on_b.pronouns.as_deref(), on_b.accent),
        ("Alice Martin", mine.bio.as_deref(), mine.pronouns.as_deref(), mine.accent)
    );
    let status = on_b.status.unwrap();
    assert_eq!((status.kind, status.text.as_deref()), (StatusKind::DoNotDisturb, Some("at the crag")));
    // The expiry comes from the checkpoint time, not from Alice's clock:
    // within the hour after the profile message was sealed.
    let seen = status.expires_at_ms.unwrap();
    assert!(seen >= expires - 60_000 && seen <= qxp_planes::now_ms() + hour, "{seen} vs {expires}");
    assert!(b.client.drain_events().iter().any(|e| matches!(e, ClientEvent::ProfileChanged { contact_id } if *contact_id == b.contact)));
    assert_eq!(b.client.contacts()[0].display_name, "Alice Martin");

    sync_until(&mut c, &mut c_feed, "carol gets the name", |cl| shared(cl, &c_contact).display_name == "Alice Martin").await;
    assert_eq!(shared(&c, &c_contact), ContactProfile { display_name: "Alice Martin".into(), ..ContactProfile::default() });

    // Sharing back to full sends Carol the rest, and nothing new to Bob.
    a.client.set_conversation_settings(conversation(&a_with_c), ConversationSettings::default()).unwrap();
    assert_eq!(a.client.state().ext.profile_due.len(), 1);
    let _ = a.client.maintenance().await;
    sync_until(&mut c, &mut c_feed, "carol gets the bio", |cl| shared(cl, &c_contact).bio.is_some()).await;
    assert_eq!(shared(&c, &c_contact).pronouns.as_deref(), Some("she/her"));

    // Invisible: contacts get no status at all.
    a.client.set_profile(alice_profile(Some(Status { kind: StatusKind::Invisible, text: None, expires_at_ms: None }))).unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "bob loses the status", |cl| shared(cl, &b.contact).status.is_none()).await;
    assert_eq!(shared(&b.client, &b.contact).bio, mine.bio);

    a.feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profile_messages_go_out_at_independent_times() {
    let planes = Planes::start(Options::default()).await;
    let mut config = planes.client_config();
    config.profile_delay_ms = (1_000, 30 * 60_000);
    let (mut a, mut b) = common::pair_of(config.clone(), NativePlatform::boxed(), planes.client_config(), NativePlatform::boxed()).await;
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("carol", "carol long password", "Carol").await.unwrap();
    let mut c_feed = c.connect_feed().await.unwrap();
    let link = c.create_invite().await.unwrap();
    a.client.accept_invite(&link).await.unwrap();
    sync_until(&mut c, &mut c_feed, "carol joins", |cl| !cl.contacts().is_empty()).await;

    let before = qxp_planes::now_ms();
    let sealed = |cl: &Client| cl.state().groups.iter().map(|g| g.sent).sum::<u64>();
    let before_sealed = sealed(&a.client);
    a.client.set_profile(alice_profile(None)).unwrap();
    let due: Vec<u64> = a.client.state().ext.profile_due.iter().map(|(_, at)| *at).collect();
    assert_eq!(due.len(), 2);
    assert!(due.iter().all(|at| *at >= before + 1_000 && *at <= qxp_planes::now_ms() + 30 * 60_000), "{due:?}");
    assert_ne!(due[0], due[1], "one draw per contact");
    // Not due yet: nothing is sealed.
    let _ = a.client.maintenance().await;
    assert_eq!(sealed(&a.client), before_sealed);
    // A second change before the planned times keeps them.
    a.client.set_profile(Profile { display_name: "Alice M.".into(), ..alice_profile(None) }).unwrap();
    let again: Vec<u64> = a.client.state().ext.profile_due.iter().map(|(_, at)| *at).collect();
    assert_eq!(again, due);
    send(&mut a.client, &a.contact, "still here").await;
    sync_until(&mut b.client, &mut b.feed, "bob hears alice", |cl| received(cl, &b.contact, "still here")).await;
    assert_eq!(shared(&b.client, &b.contact).bio, None, "no profile before its time");

    a.feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

/// A device that logged in on an existing account has no name of its own:
/// it sends no profile, which every contact would refuse as
/// malformed, until it has one; the name of its backup then goes to every
/// contact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_without_a_name_sends_its_profile_once_it_has_one() {
    let planes = Planes::start(Options::default()).await;
    let password = "dave long password";
    let mut first = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    first.register("dave", password, "Dave").await.unwrap();
    let setup = first.recovery_generate().unwrap();
    let answers: Vec<String> = setup.confirm.iter().map(|p| setup.words[usize::from(*p)].clone()).collect();
    first.recovery_confirm(password, &answers).await.unwrap();
    let words = setup.words.join(" ");
    first.backup_now().await.unwrap();

    let mut d = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    d.login("dave", password).await.unwrap();
    assert_eq!(d.profile().display_name, "");
    let mut d_feed = d.connect_feed().await.unwrap();
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("carol", "carol long password", "Carol").await.unwrap();
    let mut c_feed = c.connect_feed().await.unwrap();
    let link = d.create_invite().await.unwrap();
    let c_contact = c.accept_invite(&link).await.unwrap();
    sync_until(&mut d, &mut d_feed, "carol joins", |cl| !cl.contacts().is_empty()).await;
    let d_contact = d.contacts()[0].id.clone();

    let sealed = |cl: &Client| cl.state().groups.iter().map(|g| g.sent).sum::<u64>();
    let name_only = ConversationSettings { profile: ProfileSharing::NameOnly, ..ConversationSettings::default() };
    d.set_conversation_settings(conversation(&d_contact), name_only).unwrap();
    let before = sealed(&d);
    let _ = d.maintenance().await;
    assert_eq!(sealed(&d), before, "a profile without a name is sent");
    assert!(d.state().ext.profile_due.is_empty());

    // The backup brings the name back; the profile follows to every contact.
    assert_eq!(d.restore_backup(&words).await.unwrap().display_name, "Dave");
    assert_eq!(d.profile().display_name, "Dave");
    assert_eq!(d.state().ext.profile_due.len(), 1);
    let _ = d.maintenance().await;
    sync_until(&mut c, &mut c_feed, "carol gets the name", |cl| shared(cl, &c_contact).display_name == "Dave").await;
    assert_eq!(c.diagnostics().drops.malformed, 0);

    d_feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_status_clears_at_its_expiry_without_a_message() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let lifetime = 20_000;
    let away = Status { kind: StatusKind::Idle, text: Some("back soon".into()), expires_at_ms: Some(qxp_planes::now_ms() + lifetime) };
    a.client.set_profile(alice_profile(Some(away))).unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "bob sees the status", |cl| shared(cl, &b.contact).status.is_some()).await;
    let expires = shared(&b.client, &b.contact).status.unwrap().expires_at_ms.unwrap();
    let deposits = common::next_seq(&planes).await;

    let wait = expires.saturating_sub(qxp_planes::now_ms()) + 1_000;
    assert!(wait <= lifetime + 61_000, "{wait}");
    tokio::time::sleep(Duration::from_millis(wait)).await;
    let _ = a.client.maintenance().await;
    assert_eq!(a.client.profile().status, None);
    assert_eq!(shared(&b.client, &b.contact).status, None);
    assert_eq!(shared(&b.client, &b.contact).bio, alice_profile(None).bio, "only the status clears");
    assert_eq!(common::next_seq(&planes).await, deposits, "the expiry sends nothing");

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_profiles_and_non_contacts_change_nothing() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    b.client.set_profile(Profile { display_name: "Bob".into(), bio: Some("first bio".into()), ..Profile::default() }).unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "alice gets bob's profile", |cl| shared(cl, &a.contact).bio.is_some()).await;
    let before = shared(&a.client, &a.contact);

    let code = ContentType::Profile.code();
    let named = |name: &str| proto::ProfileBody { display_name: name.into(), ..Default::default() };
    // Valid MLS from Bob, refused by the recognizer: a bio over 190
    // bytes, a name over 64 characters, a badge field, a status of no kind,
    // a colour over 24 bits, a status of 31 days.
    let oversized = proto::ProfileBody { bio: "b".repeat(191), ..named("Bob") };
    let long_name = named(&"B".repeat(65));
    let badge = [proto::encode(&named("Bob, admin")), vec![0x32, 0x05], b"admin".to_vec()].concat();
    let no_kind = proto::ProfileBody { status: Some(proto::StatusMsg { text: "here".into(), ..Default::default() }), ..named("Bob") };
    let colour = proto::ProfileBody { accent: Some(0x0100_0000), ..named("Bob") };
    let month = proto::ProfileBody { status: Some(proto::StatusMsg { kind: 1, text: String::new(), lifetime_s: 31 * 86_400 }), ..named("Bob") };
    for body in [proto::encode(&oversized), proto::encode(&long_name), badge, proto::encode(&no_kind), proto::encode(&colour), proto::encode(&month)] {
        b.client.send_content(&b.contact, code, 1, body).await.unwrap();
    }
    send(&mut b.client, &b.contact, "after the forgeries").await;
    sync_until(&mut a.client, &mut a.feed, "alice hears bob", |cl| received(cl, &a.contact, "after the forgeries")).await;
    assert_eq!(a.client.diagnostics().drops.malformed, 6);
    assert_eq!(shared(&a.client, &a.contact), before);
    assert!(a.client.messages(&a.contact).iter().all(|m| m.text().is_some()), "no profile shows as a message");

    // Bidirectional overrides and control characters never reach the view.
    let spoof = proto::ProfileBody { bio: "pay \u{202e}0001\u{202c} now\u{0007}".into(), ..named("Bo\u{2066}b") };
    b.client.send_content(&b.contact, code, 1, proto::encode(&spoof)).await.unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "alice gets the cleaned profile", |cl| shared(cl, &a.contact).bio != before.bio).await;
    let cleaned = shared(&a.client, &a.contact);
    assert_eq!((cleaned.display_name.as_str(), cleaned.bio.as_deref()), ("Bob", Some("pay 0001 now")));

    // Blocked: Bob's profile is dropped unseen and counted.
    a.client.block(&a.contact).unwrap();
    let blocked = a.client.diagnostics().drops.blocked;
    b.client.set_profile(Profile { display_name: "Bob".into(), bio: Some("while blocked".into()), ..Profile::default() }).unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "alice drops it", |cl| cl.diagnostics().drops.blocked > blocked).await;
    assert_eq!(shared(&a.client, &a.contact).bio.as_deref(), Some("pay 0001 now"));
    a.client.unblock(&a.contact).unwrap();

    // Removed: no profile, and nothing planned for that contact.
    a.client.set_profile(Profile { display_name: "Alice A.".into(), ..Profile::default() }).unwrap();
    assert_eq!(a.client.state().ext.profile_due.len(), 1);
    a.client.remove_contact(&a.contact).unwrap();
    assert!(a.client.state().ext.profile_due.is_empty() && a.client.state().ext.peer_profiles.is_empty());
    assert_eq!(a.client.contact_profile(conversation(&a.contact)).unwrap_err(), qxp_core::CoreError::NotFound);

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Refusals of the profile API change nothing and plan nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_profiles_are_refused_locally() {
    use qxp_core::CoreError;
    let planes = Planes::start(Options::default()).await;
    let (mut a, b) = pair(&planes).await;
    a.client.set_profile(alice_profile(None)).unwrap();
    let _ = a.client.maintenance().await;
    let now = qxp_planes::now_ms();
    let cases: Vec<(Profile, CoreError)> = vec![
        (Profile { display_name: " \u{202e} ".into(), ..alice_profile(None) }, CoreError::Invalid),
        (Profile { display_name: "a".repeat(65), ..alice_profile(None) }, CoreError::TooLarge),
        (Profile { bio: Some("b".repeat(191)), ..alice_profile(None) }, CoreError::TooLarge),
        (Profile { pronouns: Some("p".repeat(33)), ..alice_profile(None) }, CoreError::TooLarge),
        (
            alice_profile(Some(Status { kind: StatusKind::Online, text: Some("s".repeat(65)), expires_at_ms: None })),
            CoreError::TooLarge,
        ),
        (alice_profile(Some(Status { kind: StatusKind::Online, text: None, expires_at_ms: Some(now - 1) })), CoreError::Invalid),
        (
            alice_profile(Some(Status { kind: StatusKind::Online, text: None, expires_at_ms: Some(now + 31 * 86_400_000) })),
            CoreError::Invalid,
        ),
    ];
    for (profile, why) in cases {
        assert_eq!(a.client.set_profile(profile.clone()).unwrap_err(), why, "{profile:?}");
    }
    assert_eq!(a.client.profile(), alice_profile(None));
    assert!(a.client.state().ext.profile_due.is_empty());
    // The same profile again plans nothing; blank fields are absent.
    a.client.set_profile(alice_profile(None)).unwrap();
    assert!(a.client.state().ext.profile_due.is_empty());
    a.client.set_profile(Profile { bio: Some("  ".into()), ..alice_profile(None) }).unwrap();
    assert_eq!(a.client.profile().bio, None);
    drop(b);
    planes.cleanup().await;
}

/// A publisher whose request channel passes through `relay`, and its two
/// contacts: the first sees the whole profile, the second the name only
/// when `name_only` is set.
async fn publisher(planes: &Planes, relay: &common::hostile::RpcRelay, name: &str, name_only: bool) -> (Client, Vec<(Client, qxp_core::client::feedconn::FeedConn, String)>) {
    let mut config = planes.client_config();
    config.poste_rpc_url = relay.url.clone();
    let mut publisher = Client::new(config, NativePlatform::boxed(), None).unwrap();
    publisher.register(name, &format!("{name} long password"), name).await.unwrap();
    let mut contacts = Vec::new();
    for i in 0..2 {
        let login = format!("{name}-contact-{i}");
        let mut contact = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
        contact.register(&login, &format!("{login} long password"), &login).await.unwrap();
        let mut feed = contact.connect_feed().await.unwrap();
        let link = contact.create_invite().await.unwrap();
        let ours = publisher.accept_invite(&link).await.unwrap();
        sync_until(&mut contact, &mut feed, "the publisher joins", |c| !c.contacts().is_empty()).await;
        let theirs = contact.contacts()[0].id.clone();
        if i == 1 && name_only {
            let settings = ConversationSettings { profile: ProfileSharing::NameOnly, ..ConversationSettings::default() };
            publisher.set_conversation_settings(conversation(&ours), settings).unwrap();
        }
        contacts.push((contact, feed, theirs));
    }
    (publisher, contacts)
}

/// The plaintext lengths of the deposits a client sent through `relay`
/// after `from` of its messages.
fn deposits(relay: &common::hostile::RpcRelay, from: usize) -> Vec<usize> {
    relay.messages()[from..].iter().filter(|m| m.from_client && m.op == qxp_wire::op::DEPOSIT).map(|m| m.len).collect()
}

/// Every profile is two envelopes of one tier to every contact: a full
/// profile (bio, status, a banner, a voice hello and every block) sent to a full and to a
/// name-only contact, and a bare one (the name alone) sent to two full
/// contacts, leave the same deposits, in number and in size. The full
/// contact still gets the banner and the blocks, the name-only one neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_and_a_bare_profile_send_the_same_envelopes() {
    let planes = Planes::start(Options::default()).await;
    let noise = || qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap().noise;
    let full_relay = common::hostile::RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), noise()).await;
    let bare_relay = common::hostile::RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), noise()).await;
    let (mut full, mut full_contacts) = publisher(&planes, &full_relay, "fanny", true).await;
    let (mut bare, mut bare_contacts) = publisher(&planes, &bare_relay, "basile", false).await;

    let blocks = every_block();
    full.set_profile(Profile { blocks: blocks.clone(), ..alice_profile(None) }).unwrap();
    full.set_voice_hello(Some((hello_memo(50), vec![9; VOICE_HELLO_WAVES]))).unwrap();
    let banner = include_bytes!("../../qxp-core/tests/data/media/meta.webp");
    full.set_banner(Some(banner.to_vec())).unwrap();
    // The banner object is put first, then the profile goes out again
    // with it; the publication measured is the next change.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let put = |c: &Client| [&c.state().ext.banner, &c.state().ext.voice_hello].iter().all(|f| f.as_ref().is_some_and(|b| b.renew_at_ms > 0));
    while !(put(&full) && full.state().ext.profile_due.is_empty()) {
        assert!(std::time::Instant::now() < deadline, "the banner never went out: {:?}", full.diagnostics());
        let _ = full.maintenance().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (full_from, bare_from) = (full_relay.messages().len(), bare_relay.messages().len());
    full.set_profile(Profile { blocks: blocks.clone(), ..alice_profile(Some(Status { kind: StatusKind::Idle, text: None, expires_at_ms: None })) }).unwrap();
    bare.set_profile(Profile { display_name: "Basile B.".into(), ..Profile::default() }).unwrap();
    for client in [&mut full, &mut bare] {
        assert_eq!(client.state().ext.profile_due.len(), 2);
        while !client.state().ext.profile_due.is_empty() {
            assert!(std::time::Instant::now() < deadline, "a profile never went out");
            let _ = client.maintenance().await;
        }
    }
    let (sent_full, sent_bare) = (deposits(&full_relay, full_from), deposits(&bare_relay, bare_from));
    assert_eq!(sent_full.len(), 4, "two envelopes to each of two contacts: {sent_full:?}");
    assert_eq!(sent_full, sent_bare, "same count and sizes for a full and a bare profile");

    let (contact, feed, id) = &mut full_contacts[0];
    sync_until(contact, feed, "the full contact gets banner and blocks", |c| {
        let p = shared(c, id);
        p.banner.is_some() && p.blocks.len() == 6
    })
    .await;
    let mut seen = shared(contact, id).blocks;
    let ProfileBlock::Voice { hello } = &mut seen[1] else { panic!("{seen:?}") };
    assert_eq!(hello.take().map(|h| (h.duration_ms, h.media)), Some((1_000, None)), "announced, not fetched");
    assert_eq!(seen, blocks);
    let (contact, feed, id) = &mut full_contacts[1];
    sync_until(contact, feed, "the name-only contact gets the name", |c| shared(c, id).display_name == "Alice Martin").await;
    let seen = shared(contact, id);
    assert_eq!((seen.banner, seen.blocks.len(), seen.bio), (None, 0, None));
    for (contact, feed, _) in full_contacts.iter_mut().chain(bare_contacts.iter_mut()) {
        let _ = contact.sync_feed(feed, 200).await;
        let d = contact.diagnostics();
        assert_eq!(d.drops, qxp_core::model::DropCounts::default(), "{d:?}");
    }
    for (_, feed, _) in full_contacts.into_iter().chain(bare_contacts) {
        feed.close().await;
    }
    planes.cleanup().await;
}

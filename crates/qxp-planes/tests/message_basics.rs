//! Message basics on the real planes: Markdown texts, delete for me, the
//! first unread message, search paging, and who has received and read
//! one of our messages, with times.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use common::{pair, received, send, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::client::feedconn::FeedStatus;
use qxp_core::client::{Client, ClientConfig, ClientEvent};
use qxp_core::content;
use qxp_core::model::{
    AppContent, ContentType, ConversationId, DeviceSettings, FileKind, GroupKind, MediaId, MediaPart, MediaState, MessageId,
    MessageState, OutgoingAttachment, OutgoingContent, Receipt, RecipientInfo, SearchQuery, TextFormat,
};
use qxp_core::{proto, CoreError};

fn conversation(contact: &str) -> ConversationId {
    ConversationId::from_text(contact).unwrap()
}

fn id_of(client: &Client, contact: &str, text: &str) -> MessageId {
    client.messages(contact).into_iter().find(|m| m.text() == Some(text)).unwrap_or_else(|| panic!("no {text:?}")).id
}

fn texts(client: &Client, contact: &str) -> Vec<String> {
    client.messages(contact).iter().filter_map(|m| m.text().map(str::to_owned)).collect()
}

fn say(body: &str, format: TextFormat) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format, reply_to: None, mentions: Vec::new(), everyone: false }
}

fn format_of(client: &Client, contact: &str, text: &str) -> TextFormat {
    let record = client.messages(contact).into_iter().find(|m| m.text() == Some(text)).unwrap();
    match client.message_views(&[record]).pop().unwrap().content {
        AppContent::Text(t) => t.format,
        other => panic!("{other:?}"),
    }
}

/// The ids found for `text`, `limit` of them after the first `offset`.
fn found(client: &Client, text: &str, limit: u32, offset: u32) -> Vec<MessageId> {
    let query = SearchQuery { text: text.into(), conversation: None, limit, offset };
    client.search(&query).unwrap().messages.into_iter().map(|m| m.id).collect()
}

/// The client as it comes back from its vault after a restart.
fn restarted(client: &mut Client, config: ClientConfig) -> Client {
    let state = client.export_state().unwrap();
    let store = client.export_message_store().unwrap();
    let mut again = Client::new(config, NativePlatform::boxed(), Some(&state)).unwrap();
    again.import_message_store(&store).unwrap();
    again
}

/// Runs every peer's background work and feed until `done` holds.
async fn all_until(peers: &mut [&mut Peer], what: &str, done: impl Fn(&[&mut Peer]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(45);
    while !done(peers) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {:?}", peers[0].client.diagnostics());
        for p in peers.iter_mut() {
            while matches!(p.client.transfer_step().await, Ok(true)) {}
            let _ = p.client.maintenance().await;
            if p.client.sync_feed(&mut p.feed, 100).await.unwrap() == FeedStatus::Reconnect {
                p.feed = p.client.connect_feed().await.unwrap();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn markdown_first_unread_delete_for_me_and_search_pages() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (to_b, to_a) = (conversation(&a.contact), conversation(&b.contact));
    b.client.set_device_settings(DeviceSettings { notifications_enabled: true, ..DeviceSettings::default() }).unwrap();

    // A Markdown text keeps its format on both sides; a text whose format
    // byte this version does not know is dropped and counted.
    a.client.send(to_b, say("**bold** plan", TextFormat::Markdown)).await.unwrap();
    for text in ["apple one", "apple two", "apple three"] {
        send(&mut a.client, &a.contact, text).await;
    }
    let unknown = proto::encode(&proto::TextBody { body: "apple hostile".into(), format: 2, ..Default::default() });
    a.client.send_content(&a.contact, ContentType::Text.code(), content::TEXT_SCHEMA_FLAGS, unknown).await.unwrap();
    send(&mut a.client, &a.contact, "apple last").await;
    sync_until(&mut b.client, &mut b.feed, "b has a's texts", |c| received(c, &b.contact, "apple last")).await;
    for (client, contact) in [(&a.client, &a.contact), (&b.client, &b.contact)] {
        assert_eq!(format_of(client, contact, "**bold** plan"), TextFormat::Markdown);
        assert_eq!(format_of(client, contact, "apple one"), TextFormat::Plain);
    }
    assert_eq!(texts(&b.client, &b.contact), ["**bold** plan", "apple one", "apple two", "apple three", "apple last"]);
    assert_eq!(b.client.diagnostics().drops.malformed, 1);
    assert_eq!(found(&b.client, "bold", 10, 0), [id_of(&b.client, &b.contact, "**bold** plan")]);

    // The divider goes above the first message not seen yet.
    let id = |text: &str| id_of(&b.client, &b.contact, text);
    let (bold, two, three, last) = (id("**bold** plan"), id("apple two"), id("apple three"), id("apple last"));
    assert_eq!(b.client.first_unread(to_a), Ok(Some(bold)));
    b.client.mark_read(to_a, two).unwrap();
    assert_eq!(b.client.first_unread(to_a), Ok(Some(three)));
    assert_eq!(b.client.unread_count(to_a), Ok(2));
    assert_eq!(b.client.first_unread(ConversationId::from_bytes([0xee; 16])), Err(CoreError::NotFound));
    assert_eq!(a.client.first_unread(to_b), Ok(None), "our own messages are never unread");

    // Search pages: two by two, no hit twice, none missed.
    let all = found(&b.client, "apple", 200, 0);
    assert_eq!(all.len(), 4);
    let (first, second) = (found(&b.client, "apple", 2, 0), found(&b.client, "apple", 2, 2));
    assert_eq!([first, second].concat(), all);
    assert!(found(&b.client, "apple", 2, 4).is_empty());

    // Delete for me: the copy, its search entry, its unread count and its
    // notification go; nothing is queued for anyone.
    let queued = b.client.pending_deposits();
    assert_eq!(b.client.delete_local(to_a, &[]), Err(CoreError::Invalid));
    assert_eq!(b.client.delete_local(ConversationId::from_bytes([0xee; 16]), &[last]), Err(CoreError::NotFound));
    assert_eq!(b.client.delete_local(to_a, &[three, last]), Ok(2));
    assert_eq!(b.client.delete_local(to_a, &[three, last, MessageId::from_bytes([0x55; 16])]), Ok(0), "already gone, or never here");
    assert_eq!(b.client.pending_deposits(), queued);
    assert_eq!(texts(&b.client, &b.contact), ["**bold** plan", "apple one", "apple two"]);
    assert_eq!(found(&b.client, "apple", 200, 0).len(), 2);
    assert!(found(&b.client, "last", 200, 0).is_empty());
    assert_eq!((b.client.unread_count(to_a), b.client.first_unread(to_a)), (Ok(0), Ok(None)));
    let notified = |events: Vec<ClientEvent>| -> Vec<String> {
        events.into_iter().filter_map(|e| match e { ClientEvent::Notify { message_id, .. } => Some(message_id), _ => None }).collect()
    };
    assert!(notified(b.client.drain_events()).is_empty(), "the notification of a deleted message is not shown");

    // After a restart the deleted messages are still gone; the sender was
    // told nothing and keeps its own.
    let mut again = restarted(&mut b.client, planes.client_config());
    assert_eq!(texts(&again, &b.contact), ["**bold** plan", "apple one", "apple two"]);
    assert!(found(&again, "last", 200, 0).is_empty());
    assert_eq!(format_of(&again, &b.contact, "**bold** plan"), TextFormat::Markdown);
    send(&mut a.client, &a.contact, "apple extra").await;
    sync_until(&mut b.client, &mut b.feed, "b hears a again", |c| received(c, &b.contact, "apple extra")).await;
    assert_eq!(notified(b.client.drain_events()), [id_of(&b.client, &b.contact, "apple extra").to_text()]);
    assert_eq!(texts(&a.client, &a.contact).len(), 6);
    assert_eq!(a.client.delete_local(to_b, &[id_of(&a.client, &a.contact, "apple one")]), Ok(1), "one of ours, sent");

    // One of ours that has not left yet cannot be deleted for us alone:
    // it would still be sent.
    let mut slow = planes.client_config();
    slow.send_delay_ms = Some((600_000, 600_000));
    let mut waiting = restarted(&mut again, slow);
    let held = waiting.send(to_a, say("not gone yet", TextFormat::Plain)).await.unwrap();
    assert_eq!(waiting.delete_local(to_a, &[two, held]), Err(CoreError::NotEditable));
    assert!(texts(&waiting, &b.contact).contains(&"apple two".to_owned()), "nothing removed when one is refused");

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x1234_5678_u32;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

/// Steps `peer` until the whole file of `id` is ready, checking it as the
/// platform's vault does; returns its cache entry.
async fn fetched(peer: &mut Peer, id: MessageId) -> MediaId {
    let mut vault: HashMap<(MediaId, u32), Vec<u8>> = HashMap::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        assert!(Instant::now() < deadline, "the file never came: {:?}", peer.client.attachment_state(id));
        while matches!(peer.client.transfer_step().await, Ok(true)) {}
        let _ = peer.client.maintenance().await;
        for blob in peer.client.export_media_blobs() {
            if let Some(bytes) = blob.bytes {
                vault.insert((blob.media, blob.piece), bytes);
            }
        }
        match peer.client.attachment_state(id).unwrap().full {
            MediaState::Ready { media, .. } => return media,
            MediaState::Checking { media, pieces } => {
                let blobs: Vec<u8> = (0..pieces).flat_map(|i| vault[&(media, i)].clone()).collect();
                peer.client.check_media(media, &blobs).unwrap();
            }
            MediaState::Remote => peer.client.fetch_attachment(id, MediaPart::Full).unwrap(),
            _ => {}
        }
    }
}

/// Deleting a file for me drops its cached bytes on this device only:
/// the sender who deletes its own copy leaves the object on the Poste,
/// and the receiver still fetches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_for_me_drops_the_cached_file_and_leaves_the_poste_alone() {
    let planes = Planes::start(Options { tokens_per_minute: 100_000, ..Options::default() }).await;
    let (mut a, mut b) = pair(&planes).await;
    let (to_b, to_a) = (conversation(&a.contact), conversation(&b.contact));
    let file = OutgoingAttachment { kind: FileKind::File, mime: "application/octet-stream".into(), name: Some("notes.bin".into()), waveform: None };
    let id = a.client.send_attachment(to_b, file, noise(20_000), None).unwrap();
    all_until(&mut [&mut a], "the file is uploaded and deposited", |ps| {
        matches!(ps[0].client.attachment_state(id).unwrap().full, MediaState::Ready { .. }) && ps[0].client.pending_deposits() == 0
    })
    .await;
    let MediaState::Ready { media: own, .. } = a.client.attachment_state(id).unwrap().full else { panic!() };
    a.client.export_media_blobs();

    assert_eq!(a.client.delete_local(to_b, &[id]), Ok(1));
    assert_eq!(a.client.attachment_state(id).unwrap_err(), CoreError::NotFound);
    let dropped = |client: &mut Client, media: MediaId| client.export_media_blobs().iter().any(|b| b.media == media && b.bytes.is_none());
    assert!(dropped(&mut a.client, own), "the vault is told to delete the cached bytes");
    assert!(a.client.state().ext.media.object_deletes.is_empty(), "the object stays on the Poste");
    let _ = a.client.maintenance().await;

    all_until(&mut [&mut b], "b has the message", |ps| ps[0].client.messages(&ps[0].contact).iter().any(|m| m.id == id)).await;
    let cached = fetched(&mut b, id).await;
    assert_eq!(b.client.delete_local(to_a, &[id]), Ok(1));
    assert_eq!(b.client.attachment_state(id).unwrap_err(), CoreError::NotFound);
    assert!(dropped(&mut b.client, cached));

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

fn now_ms() -> u64 {
    u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

fn receipts_on(client: &mut Client, on: bool) {
    let mut s = client.settings();
    s.read_receipts = on;
    client.set_settings(s);
}

fn info(client: &Client, conversation: ConversationId, id: MessageId) -> (MessageState, Vec<RecipientInfo>) {
    let info = client.message_info(conversation, id).unwrap();
    assert_eq!(info.message, id);
    (info.status, info.recipients)
}

/// Message info: per recipient, delivered and read with the time this
/// device learned it. Reads show only while our own read receipts are on;
/// forged receipts change nothing; only our own messages have any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_info_says_who_has_it_and_who_read_it() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (to_b, to_a) = (conversation(&a.contact), conversation(&b.contact));
    for p in [&mut a, &mut b] {
        receipts_on(&mut p.client, true);
    }
    let started = now_ms();
    send(&mut a.client, &a.contact, "hello").await;
    let hello = id_of(&a.client, &a.contact, "hello");
    let nobody = RecipientInfo { member: None, delivered: false, delivered_at_ms: None, read: false, read_at_ms: None };
    assert_eq!(info(&a.client, to_b, hello).1, std::slice::from_ref(&nobody));

    // Forged by Bob before he has anything to answer: a receipt for a
    // message that never was, and one for his own message.
    send(&mut b.client, &b.contact, "bob's own").await;
    all_until(&mut [&mut a, &mut b], "a has bob's", |ps| received(&ps[0].client, &ps[0].contact, "bob's own")).await;
    let bobs = id_of(&a.client, &a.contact, "bob's own");
    let code = ContentType::ReadReceipt.code();
    for up_to in [MessageId::from_bytes([0x55; 16]), bobs] {
        let body = content::receipt_body(&Receipt { delivered: Some(up_to), read: Some(up_to) });
        b.client.send_content(&b.contact, code, 1, body).await.unwrap();
    }
    send(&mut a.client, &a.contact, "after").await;
    let after = id_of(&a.client, &a.contact, "after");
    all_until(&mut [&mut a, &mut b], "a sees hello delivered", |ps| info(&ps[0].client, to_b, hello).0 == MessageState::Delivered).await;
    let drops = a.client.diagnostics().drops;
    assert_eq!((drops.unknown_target, drops.receipts_refused), (1, 1), "{drops:?}");
    let (_, recipients) = info(&a.client, to_b, hello);
    let delivered_at = recipients[0].delivered_at_ms.unwrap();
    assert!((started..=now_ms()).contains(&delivered_at));
    assert_eq!(recipients, [RecipientInfo { delivered: true, delivered_at_ms: Some(delivered_at), ..nobody.clone() }]);

    // Bob reads up to "after": both show read, each with a time.
    all_until(&mut [&mut b, &mut a], "b has after", |ps| received(&ps[0].client, &ps[0].contact, "after")).await;
    b.client.mark_read(to_a, id_of(&b.client, &b.contact, "after")).unwrap();
    all_until(&mut [&mut a, &mut b], "a sees after read", |ps| info(&ps[0].client, to_b, after).0 == MessageState::Read).await;
    for id in [hello, after] {
        let (status, recipients) = info(&a.client, to_b, id);
        let [r] = recipients.as_slice() else { panic!("{recipients:?}") };
        assert_eq!((status, r.member, r.delivered, r.read), (MessageState::Read, None, true, true));
        assert!(r.read_at_ms.unwrap() >= r.delivered_at_ms.unwrap() && r.delivered_at_ms.unwrap() >= started);
    }
    assert_eq!(info(&a.client, to_b, hello).1[0].delivered_at_ms, Some(delivered_at), "the first time is kept");

    // Read receipts off on our side: we no longer see who read.
    receipts_on(&mut a.client, false);
    let (status, recipients) = info(&a.client, to_b, after);
    assert_eq!((status, recipients[0].delivered, recipients[0].read, recipients[0].read_at_ms), (MessageState::Delivered, true, false, None));
    send(&mut a.client, &a.contact, "unseen").await;
    let unseen = id_of(&a.client, &a.contact, "unseen");
    all_until(&mut [&mut b, &mut a], "b has unseen", |ps| received(&ps[0].client, &ps[0].contact, "unseen")).await;
    b.client.mark_read(to_a, id_of(&b.client, &b.contact, "unseen")).unwrap();
    // His device tells her nothing of it: "unseen" said she does
    // not want to know. A modified one does; hers ignores it.
    all_until(&mut [&mut a, &mut b], "a sees unseen delivered", |ps| ps[0].client.message_info(to_b, unseen).unwrap().recipients[0].delivered).await;
    assert_eq!(a.client.diagnostics().drops.receipts_ignored, 0);
    let body = content::receipt_body(&Receipt { delivered: None, read: Some(unseen) });
    b.client.send_content(&b.contact, code, 1, body).await.unwrap();
    all_until(&mut [&mut a, &mut b], "bob's read receipt is ignored", |ps| ps[0].client.diagnostics().drops.receipts_ignored == 1).await;
    receipts_on(&mut a.client, true);
    let (status, recipients) = info(&a.client, to_b, unseen);
    assert_eq!((status, recipients[0].delivered, recipients[0].read), (MessageState::Delivered, true, false), "a read received while off is not kept");

    // Only our own messages have an info; an unknown one has none.
    assert_eq!(a.client.message_info(to_b, bobs).unwrap_err(), CoreError::Invalid);
    assert_eq!(a.client.message_info(to_b, MessageId::from_bytes([0x55; 16])).unwrap_err(), CoreError::NotFound);
    assert_eq!(a.client.message_info(ConversationId::from_bytes([0xee; 16]), hello).unwrap_err(), CoreError::NotFound);
    // After a restart the times are still there.
    let again = restarted(&mut a.client, planes.client_config());
    assert_eq!(again.message_info(to_b, hello).unwrap().recipients[0].delivered_at_ms, Some(delivered_at));

    // A group: one line per other member.
    let mut carol_config = planes.client_config();
    carol_config.receipt_delay_ms = Some((600_000, 600_000));
    let mut carol = Client::new(carol_config, NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let carol_feed = carol.connect_feed().await.unwrap();
    let mut c = Peer { client: carol, feed: carol_feed, contact: String::new() };
    let group = a.client.create_group("Lunch", GroupKind::Classic).unwrap();
    let group_id = a.client.group_id(group).unwrap();
    let kps = vec![b.client.group_key_package(&group_id, "").unwrap(), c.client.group_key_package(&group_id, "").unwrap()];
    a.client.add_group_members(group, &kps).await.unwrap();
    let invitations = a.client.group_invitations(group).unwrap();
    b.client.join_group(&invitations[0], "Lunch").await.unwrap();
    c.client.join_group(&invitations[1], "Lunch").await.unwrap();
    receipts_on(&mut c.client, true);
    let member = |client: &Client| client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member;
    let (bob, carol) = (member(&b.client), member(&c.client));

    let lunch = a.client.send(group, say("lunch?", TextFormat::Markdown)).await.unwrap();
    let text_in = |p: &Peer, text: &str| p.client.message_page(group, None, 200).unwrap().into_iter().find(|m| m.text() == Some(text)).map(|m| m.id);
    all_until(&mut [&mut a, &mut b, &mut c], "everyone has it", |ps| ps.iter().all(|p| text_in(p, "lunch?").is_some())).await;
    let seen = b.client.message_page(group, None, 200).unwrap().into_iter().find(|m| m.id == lunch).unwrap();
    assert!(matches!(b.client.message_views(&[seen]).pop().unwrap().content, AppContent::Text(t) if t.format == TextFormat::Markdown));
    c.client.send(group, say("on my way", TextFormat::Plain)).await.unwrap();
    all_until(&mut [&mut a, &mut b, &mut c], "delivered to both", |ps| info(&ps[0].client, group, lunch).0 == MessageState::Delivered).await;
    b.client.mark_read(group, lunch).unwrap();
    all_until(&mut [&mut a, &mut b, &mut c], "read by bob", |ps| info(&ps[0].client, group, lunch).1.iter().any(|r| r.read)).await;
    let (status, recipients) = info(&a.client, group, lunch);
    assert_eq!(status, MessageState::Delivered);
    let mut members = [bob, carol];
    members.sort_unstable();
    assert_eq!(recipients.iter().map(|r| r.member).collect::<Vec<_>>(), members.map(Some));
    for r in &recipients {
        assert!(r.delivered && r.delivered_at_ms.is_some(), "{r:?}");
        assert_eq!((r.read, r.read_at_ms.is_some()), (r.member == Some(bob), r.member == Some(bob)), "{r:?}");
    }
    assert_eq!(b.client.message_info(group, lunch).unwrap_err(), CoreError::Invalid, "not bob's message");
    // The group's messages are searched like any conversation's.
    let in_group = SearchQuery { text: "lunch".into(), conversation: Some(group), limit: 10, offset: 0 };
    assert_eq!(b.client.search(&in_group).unwrap().messages.into_iter().map(|m| m.id).collect::<Vec<_>>(), [lunch]);

    for p in [a, b, c] {
        p.feed.close().await;
    }
    planes.cleanup().await;
}

//! Forwarding on the real planes: a forwarded message is a new
//! message of the forwarder, marked "Forwarded", that carries the text or
//! the file and nothing of where it came from. A forwarded file is sealed
//! again under a new key and uploaded again for each conversation.
//! Sources that cannot be forwarded and targets we cannot write to are
//! refused before anything is sent, and a peer that sets the mark on
//! content that cannot carry it breaks nothing.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use common::{pair, received, send, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::attachment::{pack_voice, strip_metadata, Manifest, ReplicaIndex};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::forward::{ForwardSource, ForwardedMessage, MAX_FORWARD_MESSAGES, MAX_FORWARD_TARGETS};
use qxp_core::client::Client;
use qxp_core::content;
use qxp_core::model::{
    AppContent, Author, ContentType, ConversationId, Emoji, ExpiryTimer, FileKind, GroupKind, GroupPolicyChange, MediaBlob,
    MediaId, MediaPart, MediaState, MessageFlags, MessageId, MessageRecord, MessageView, NetworkInfo, NetworkKind,
    OutgoingAttachment, OutgoingContent, Reaction, StoredContent, Text, TextFormat, VoiceBitrate,
};
use qxp_core::{proto, CoreError};

fn options() -> Options {
    Options { checkpoint_push_ms: 500, tokens_per_minute: 100_000, ..Options::default() }
}

fn conversation(contact: &str) -> ConversationId {
    ConversationId::from_text(contact).unwrap()
}

fn page(client: &Client, conversation: ConversationId) -> Vec<MessageRecord> {
    client.message_page(conversation, None, 200).unwrap_or_default()
}

fn by_text(client: &Client, conversation: ConversationId, text: &str) -> Option<MessageRecord> {
    page(client, conversation).into_iter().find(|m| m.text() == Some(text))
}

fn by_id(client: &Client, conversation: ConversationId, id: MessageId) -> Option<MessageRecord> {
    page(client, conversation).into_iter().find(|m| m.id == id)
}

fn view(client: &Client, record: &MessageRecord) -> MessageView {
    client.message_views(std::slice::from_ref(record)).remove(0)
}

fn text_of(view: &MessageView) -> Text {
    match &view.content {
        AppContent::Text(t) => t.clone(),
        other => panic!("not a text: {other:?}"),
    }
}

const FORWARDED: MessageFlags = MessageFlags { silent: false, forwarded: true, view_once: false };

fn text_only(message: MessageId) -> ForwardSource {
    ForwardSource { message, data: None, thumbnail: None }
}

/// A third account, in contact with `peer`: (client, feed, its contact id
/// for `peer`, `peer`'s contact id for it).
async fn third(planes: &Planes, peer: &mut Peer, name: &str) -> (Client, FeedConn, String, String) {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(name, "a long enough password", name).await.unwrap();
    let mut feed = c.connect_feed().await.unwrap();
    let link = c.create_invite().await.unwrap();
    let theirs = peer.client.accept_invite(&link).await.unwrap();
    sync_until(&mut c, &mut feed, "the third joins", |cl| !cl.contacts().is_empty()).await;
    let ours = c.contacts()[0].id.clone();
    (c, feed, ours, theirs)
}

/// Bob forwards a text of Alice (a reply, edited, with a reaction) to
/// Carol: Carol reads the last text under "Forwarded", written by Bob,
/// with no quote, no thread, no reaction, no edit mark and another id.
/// A Markdown text keeps its format.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_text_carries_the_words_and_nothing_of_its_origin() {
    let planes = Planes::start(options()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (mut c, mut c_feed, c_contact, b_with_c) = third(&planes, &mut b, "carol").await;
    let (from_a, to_c) = (conversation(&b.contact), conversation(&b_with_c));

    send(&mut a.client, &a.contact, "the question").await;
    let question = by_text(&a.client, conversation(&a.contact), "the question").unwrap().id;
    let news = a.client.send_reply(&a.contact, "the news", Some(question)).await.unwrap();
    let _ = a.client.maintenance().await;
    a.client.edit_message(conversation(&a.contact), news, "the news, corrected").await.unwrap();
    let markdown = Text { body: "**loud** news".into(), format: TextFormat::Markdown, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: MessageFlags::default() };
    let markdown_id = a.client.send_app_content(conversation(&a.contact), &AppContent::Text(markdown)).await.unwrap();
    send(&mut a.client, &a.contact, "that is all").await;
    sync_until(&mut b.client, &mut b.feed, "bob has alice's texts", |cl| received(cl, &b.contact, "that is all")).await;
    b.client.react(from_a, Reaction { target: news, emoji: Emoji::parse("👍").unwrap(), add: true }).await.unwrap();
    let source = by_id(&b.client, from_a, news).unwrap();
    assert_eq!((source.text(), source.reply_to(), source.edits.len(), source.reactions.len()), (Some("the news, corrected"), Some(question), 1, 1));

    let sent = b.client.forward_messages(vec![text_only(news), text_only(markdown_id)], &[to_c]).await.unwrap();
    let _ = b.client.maintenance().await;
    assert_eq!(sent.len(), 2);
    assert_eq!((sent[0].source, sent[0].conversation, sent[1].source, sent[1].conversation), (news, to_c, markdown_id, to_c));
    let (new_id, new_markdown) = (sent[0].message, sent[1].message);
    assert!(new_id != news && new_markdown != markdown_id && new_id != new_markdown);

    // Bob's own copy shows the mark too.
    let own = by_id(&b.client, to_c, new_id).unwrap();
    assert!(own.from_me());
    assert_eq!(text_of(&view(&b.client, &own)).flags, FORWARDED);
    // Nothing went back to Alice's conversation.
    assert!(by_id(&b.client, from_a, new_id).is_none());

    sync_until(&mut c, &mut c_feed, "carol has the forwards", |cl| by_id(cl, conversation(&c_contact), new_markdown).is_some()).await;
    let got = by_id(&c, conversation(&c_contact), new_id).unwrap();
    assert!(matches!(got.author, Author::Peer { .. }));
    assert_eq!((got.reply_to(), got.thread(), got.edits.len(), got.reactions.len()), (None, new_id, 0, 0));
    let shown = view(&c, &got);
    assert_eq!((shown.edited, shown.quote.is_none(), shown.reactions.len()), (false, true, 0));
    let text = text_of(&shown);
    assert_eq!(text, Text { body: "the news, corrected".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: FORWARDED });
    let got = by_id(&c, conversation(&c_contact), new_markdown).unwrap();
    let text = text_of(&view(&c, &got));
    assert_eq!((text.body.as_str(), text.format, text.flags), ("**loud** news", TextFormat::Markdown, FORWARDED));
    // The mark is in the JSON the interfaces read.
    let json = serde_json::to_value(view(&c, &got)).unwrap();
    assert_eq!(json["content"]["flags"]["forwarded"], serde_json::json!(true));
    // Carol holds no message of Alice's conversation.
    assert!(page(&c, conversation(&c_contact)).iter().all(|m| m.id != news && m.id != question && m.id != markdown_id));
    assert_eq!(c.diagnostics().drops.malformed, 0);

    // A text Carol wrote is not marked.
    send(&mut c, &c_contact, "thanks").await;
    assert_eq!(text_of(&view(&c, &by_text(&c, conversation(&c_contact), "thanks").unwrap())).flags, MessageFlags::default());

    a.feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

/// Forwarding to several conversations at once, a group among them; then
/// every refusal, none of which sends anything: unknown source, deleted
/// source, a timer line, no target, too many, an unknown conversation, a
/// blocked contact, a locked group for a plain member, a group we were
/// removed from (as target and as source).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwards_reach_groups_and_refusals_send_nothing() {
    let planes = Planes::start(options()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (mut c, mut c_feed, c_contact, b_with_c) = third(&planes, &mut b, "carol").await;
    let (from_a, to_c) = (conversation(&b.contact), conversation(&b_with_c));

    // Carol owns a group with Bob in it.
    let group = c.create_group("Lunch", GroupKind::Community).unwrap();
    let group_id = c.group_id(group).unwrap();
    let kp = b.client.group_key_package(&group_id, "").unwrap();
    c.add_group_members(group, &[kp]).await.unwrap();
    let invitations = c.group_invitations(group).unwrap();
    assert_eq!(b.client.join_group(&invitations[0], "Lunch").await.unwrap(), group);

    send(&mut a.client, &a.contact, "worth sharing").await;
    send(&mut a.client, &a.contact, "soon gone").await;
    sync_until(&mut b.client, &mut b.feed, "bob has alice's texts", |cl| received(cl, &b.contact, "soon gone")).await;
    let source = by_text(&b.client, from_a, "worth sharing").unwrap().id;
    let gone = by_text(&b.client, from_a, "soon gone").unwrap().id;

    let sent = b.client.forward_message(text_only(source), &[to_c, group]).await.unwrap();
    let _ = b.client.maintenance().await;
    assert_eq!(sent.iter().map(|s| (s.source, s.conversation)).collect::<Vec<_>>(), [(source, to_c), (source, group)]);
    assert_ne!(sent[0].message, sent[1].message);
    let in_group = sent[1].message;
    assert_eq!(text_of(&view(&b.client, &by_id(&b.client, group, in_group).unwrap())).flags, FORWARDED);
    sync_until(&mut c, &mut c_feed, "carol has both forwards", |cl| {
        by_id(cl, group, in_group).is_some() && by_id(cl, conversation(&c_contact), sent[0].message).is_some()
    })
    .await;
    let got = by_id(&c, group, in_group).unwrap();
    let text = text_of(&view(&c, &got));
    assert_eq!((text.body.as_str(), text.flags, text.mentions.len(), text.everyone), ("worth sharing", FORWARDED, 0, false));
    assert!(matches!(got.author, Author::Peer { .. }));

    // Alice deletes one for everyone and sets a timer: neither the
    // "Message deleted" line nor the timer line can be forwarded.
    a.client.delete_for_everyone(conversation(&a.contact), &[by_text(&a.client, conversation(&a.contact), "soon gone").unwrap().id]).await.unwrap();
    let timer_line = a.client.set_expiry_timer(conversation(&a.contact), ExpiryTimer::Day1).await.unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "bob sees the timer line", |cl| by_id(cl, from_a, timer_line).is_some()).await;
    assert!(matches!(by_id(&b.client, from_a, gone).unwrap().content, StoredContent::Deleted));

    b.client.block(&b_with_c).unwrap();
    let before = (b.client.pending_deposits(), page(&b.client, to_c).len(), page(&b.client, group).len(), page(&b.client, from_a).len());
    let unknown_conversation = ConversationId::from_bytes([0x51; 16]);
    let many_targets = vec![from_a; MAX_FORWARD_TARGETS + 1];
    let many_sources: Vec<ForwardSource> = (0..=MAX_FORWARD_MESSAGES).map(|_| text_only(source)).collect();
    for (what, sources, targets, expected) in [
        ("unknown source", vec![text_only(MessageId::from_bytes([0x5a; 16]))], vec![from_a], CoreError::NotFound),
        ("deleted source", vec![text_only(gone)], vec![from_a], CoreError::Invalid),
        ("timer line", vec![text_only(timer_line)], vec![from_a], CoreError::Invalid),
        ("one bad source among good ones", vec![text_only(source), text_only(gone)], vec![from_a], CoreError::Invalid),
        ("bytes with a text", vec![ForwardSource { message: source, data: Some(vec![1, 2, 3]), thumbnail: None }], vec![from_a], CoreError::Invalid),
        ("no target", vec![text_only(source)], Vec::new(), CoreError::Invalid),
        ("no source", Vec::new(), vec![from_a], CoreError::Invalid),
        ("too many targets", vec![text_only(source)], many_targets, CoreError::TooLarge),
        ("too many sources", many_sources, vec![from_a], CoreError::TooLarge),
        ("the same target twice", vec![text_only(source)], vec![from_a, from_a], CoreError::Invalid),
        ("unknown conversation", vec![text_only(source)], vec![from_a, unknown_conversation], CoreError::NotFound),
        ("blocked contact", vec![text_only(source)], vec![from_a, to_c], CoreError::Blocked),
    ] {
        assert_eq!(b.client.forward_messages(sources, &targets).await.unwrap_err(), expected, "{what}");
    }
    assert_eq!(before, (b.client.pending_deposits(), page(&b.client, to_c).len(), page(&b.client, group).len(), page(&b.client, from_a).len()));
    b.client.unblock(&b_with_c).unwrap();

    // The owner locks the chat: Bob, a plain member, may not write there.
    c.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    let locked = |cl: &Client| cl.groups().iter().any(|g| g.conversation == group && g.locked);
    sync_until(&mut c, &mut c_feed, "lock ordered", locked).await;
    sync_until(&mut b.client, &mut b.feed, "bob sees the lock", locked).await;
    let before = (b.client.pending_deposits(), page(&b.client, group).len(), page(&b.client, to_c).len());
    assert!(matches!(b.client.forward_message(text_only(source), &[to_c, group]).await, Err(CoreError::Conflict(_))));
    assert_eq!(before, (b.client.pending_deposits(), page(&b.client, group).len(), page(&b.client, to_c).len()));

    // Removed from the group: nothing goes there, and what Bob kept of it
    // does not leave either.
    let bob_member = b.client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member;
    c.send(group, OutgoingContent::Text { body: "group only".into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }).await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "bob reads the group", |cl| by_text(cl, group, "group only").is_some()).await;
    let of_group = by_text(&b.client, group, "group only").unwrap().id;
    c.remove_group_member(group, bob_member).await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "bob removed", |cl| cl.groups().iter().any(|g| g.conversation == group && g.removed)).await;
    let before = (b.client.pending_deposits(), page(&b.client, to_c).len());
    assert_eq!(b.client.forward_message(text_only(source), &[group]).await.unwrap_err(), CoreError::NotFound);
    assert_eq!(b.client.forward_message(text_only(of_group), &[to_c]).await.unwrap_err(), CoreError::NotFound);
    assert_eq!(before, (b.client.pending_deposits(), page(&b.client, to_c).len()));

    a.feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

/// A JPEG without metadata, as the composer sends it.
fn photo() -> Vec<u8> {
    strip_metadata(include_bytes!("../../qxp-core/tests/data/media/gps-orient6.jpg")).unwrap()
}

fn preview() -> Vec<u8> {
    strip_metadata(include_bytes!("../../qxp-core/tests/data/media/meta.png")).unwrap()
}

fn memo(seconds: u32) -> Vec<u8> {
    let frames = seconds as usize * 50;
    let bytes: Vec<u8> = (0..frames * 40).map(|i| (i % 249) as u8 | 1).collect();
    pack_voice(VoiceBitrate::Kbps16, &bytes, &vec![40; frames]).unwrap()
}

/// The platform's vault for cache blobs, one per piece.
#[derive(Default)]
struct Vault(HashMap<(MediaId, u32), Vec<u8>>);

impl Vault {
    fn sync(&mut self, client: &mut Client) {
        for MediaBlob { media, piece, bytes } in client.export_media_blobs() {
            match bytes {
                Some(bytes) => {
                    self.0.insert((media, piece), bytes);
                }
                None => self.0.retain(|(m, _), _| *m != media),
            }
        }
    }

    /// The plaintext of a part, checked first when it waits for it.
    fn read(&mut self, client: &mut Client, id: MessageId, part: MediaPart) -> Vec<u8> {
        self.sync(client);
        let state = |c: &Client| {
            let s = c.attachment_state(id).unwrap();
            if part == MediaPart::Full { s.full } else { s.thumbnail.unwrap() }
        };
        if let MediaState::Checking { media, pieces } = state(client) {
            let blobs: Vec<u8> = (0..pieces).flat_map(|i| self.0[&(media, i)].clone()).collect();
            client.check_media(media, &blobs).unwrap();
            self.sync(client);
        }
        let MediaState::Ready { media, pieces, .. } = state(client) else { panic!("not ready: {:?}", state(client)) };
        (0..pieces).flat_map(|i| client.open_media_piece(media, i, self.0.get(&(media, i)).map(Vec::as_slice)).unwrap().to_vec()).collect()
    }
}

/// Steps the transfers and reads the feed until `done`.
async fn run_until(client: &mut Client, feed: &mut FeedConn, what: &str, done: impl Fn(&Client) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !done(client) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}; {:?}", client.diagnostics());
        while matches!(client.transfer_step().await, Ok(true)) {}
        client.maintenance().await.ok();
        if let FeedStatus::Reconnect = client.sync_feed(feed, 200).await.unwrap() {
            *feed = client.connect_feed().await.unwrap();
        }
    }
}

fn manifests(record: &MessageRecord) -> (Manifest, Option<Manifest>) {
    let StoredContent::Attachment { full, thumbnail } = &record.content else { panic!("not an attachment") };
    (full.manifest().unwrap(), thumbnail.as_ref().map(|t| t.manifest().unwrap()))
}

/// Every object id and read capability a manifest names, over all its
/// replicas.
fn capabilities(m: &Manifest) -> HashSet<[u8; 32]> {
    (0..m.replicas().get())
        .flat_map(|r| m.locators(ReplicaIndex::new(r)).unwrap())
        .flat_map(|l| [*l.object_id.as_bytes(), *l.read_cap.as_bytes()])
        .collect()
}

fn attachment_of(view: &MessageView) -> qxp_core::model::AttachmentView {
    match &view.content {
        AppContent::Attachment(a) => a.clone(),
        other => panic!("not an attachment: {other:?}"),
    }
}

/// Bob forwards a photo (with its preview) and a voice memo of Alice to
/// Carol and back to Alice: each copy has its own file key, object ids and
/// read capabilities, shared with neither the source nor the other copy;
/// Carol reads the same bytes under "Forwarded". Bytes that are not the
/// source's, or missing, are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_file_is_sealed_and_uploaded_again_for_each_conversation() {
    let planes = Planes::start(options()).await;
    let (mut a, mut b) = pair(&planes).await;
    let (mut c, mut c_feed, c_contact, b_with_c) = third(&planes, &mut b, "carol").await;
    let (from_a, to_c, c_from_b) = (conversation(&b.contact), conversation(&b_with_c), conversation(&c_contact));
    for client in [&mut b.client, &mut c] {
        client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    }
    let (photo, thumb, spoken) = (photo(), preview(), memo(3));
    let wave: Vec<u8> = (0..32).map(|i| (i * 7) as u8).collect();
    let image = OutgoingAttachment { kind: FileKind::Image, mime: "image/jpeg".into(), name: None, waveform: None };
    let voice = OutgoingAttachment { kind: FileKind::Voice, mime: "audio/opus".into(), name: None, waveform: Some(wave.clone()) };
    let photo_id = a.client.send_attachment(conversation(&a.contact), image, photo.clone(), Some(thumb.clone())).unwrap();
    let memo_id = a.client.send_attachment(conversation(&a.contact), voice, spoken.clone(), None).unwrap();
    run_until(&mut a.client, &mut a.feed, "alice's uploads", |cl| cl.pending_deposits() == 0 && cl.stalled_uploads().is_empty() && by_id(cl, conversation(&a.contact), memo_id).is_some_and(|m| m.seq.is_some())).await;
    run_until(&mut b.client, &mut b.feed, "bob has both files", |cl| by_id(cl, from_a, photo_id).is_some() && by_id(cl, from_a, memo_id).is_some()).await;

    // Bob opens them, as his app does before it can forward them.
    let mut vault = Vault::default();
    for id in [photo_id, memo_id] {
        b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    }
    run_until(&mut b.client, &mut b.feed, "bob's downloads", |cl| {
        [photo_id, memo_id].iter().all(|id| matches!(cl.attachment_state(*id).unwrap().full, MediaState::Checking { .. } | MediaState::Ready { .. }))
            && matches!(cl.attachment_state(photo_id).unwrap().thumbnail, Some(MediaState::Checking { .. } | MediaState::Ready { .. }))
    })
    .await;
    let photo_bytes = vault.read(&mut b.client, photo_id, MediaPart::Full);
    let thumb_bytes = vault.read(&mut b.client, photo_id, MediaPart::Thumbnail);
    let memo_bytes = vault.read(&mut b.client, memo_id, MediaPart::Full);
    assert!(photo_bytes == photo && thumb_bytes == thumb && memo_bytes == spoken);
    let needs = b.client.forward_info(photo_id).unwrap();
    assert_eq!((needs.file, needs.thumbnail), (true, true));
    let needs = b.client.forward_info(memo_id).unwrap();
    assert_eq!((needs.file, needs.thumbnail), (true, false));

    // Refused before anything is prepared: no bytes, other bytes, a
    // preview that is not the source's, a preview for a memo.
    let before = (b.client.pending_deposits(), page(&b.client, to_c).len(), b.client.stalled_uploads().len());
    let mut other = photo.clone();
    *other.last_mut().unwrap() ^= 1;
    for (what, source, expected) in [
        ("no bytes", ForwardSource { message: photo_id, data: None, thumbnail: None }, CoreError::Invalid),
        ("other bytes", ForwardSource { message: photo_id, data: Some(other), thumbnail: None }, CoreError::AuthFailed),
        ("cut bytes", ForwardSource { message: photo_id, data: Some(photo[..photo.len() - 1].to_vec()), thumbnail: None }, CoreError::AuthFailed),
        ("the photo as its preview", ForwardSource { message: photo_id, data: Some(photo.clone()), thumbnail: Some(photo.clone()) }, CoreError::AuthFailed),
        ("a preview for a memo", ForwardSource { message: memo_id, data: Some(spoken.clone()), thumbnail: Some(thumb.clone()) }, CoreError::Invalid),
        ("the memo's bytes for the photo", ForwardSource { message: photo_id, data: Some(spoken.clone()), thumbnail: None }, CoreError::AuthFailed),
    ] {
        assert_eq!(b.client.forward_message(source, &[to_c]).await.unwrap_err(), expected, "{what}");
    }
    assert_eq!(before, (b.client.pending_deposits(), page(&b.client, to_c).len(), b.client.stalled_uploads().len()));

    let sources = vec![
        ForwardSource { message: photo_id, data: Some(photo_bytes), thumbnail: Some(thumb_bytes) },
        ForwardSource { message: memo_id, data: Some(memo_bytes), thumbnail: None },
    ];
    let sent: Vec<ForwardedMessage> = b.client.forward_messages(sources, &[to_c, from_a]).await.unwrap();
    assert_eq!(
        sent.iter().map(|s| (s.source, s.conversation)).collect::<Vec<_>>(),
        [(photo_id, to_c), (photo_id, from_a), (memo_id, to_c), (memo_id, from_a)]
    );
    let (photo_c, photo_a, memo_c) = (sent[0].message, sent[1].message, sent[2].message);

    // No key, object id or read capability in common, between the
    // source and a copy or between two copies.
    let (source_full, source_thumb) = manifests(&by_id(&b.client, from_a, photo_id).unwrap());
    let (c_full, c_thumb) = manifests(&by_id(&b.client, to_c, photo_c).unwrap());
    let (a_full, a_thumb) = manifests(&by_id(&b.client, from_a, photo_a).unwrap());
    let (source_memo, _) = manifests(&by_id(&b.client, from_a, memo_id).unwrap());
    let (c_memo, _) = manifests(&by_id(&b.client, to_c, memo_c).unwrap());
    let all = [&source_full, source_thumb.as_ref().unwrap(), &c_full, c_thumb.as_ref().unwrap(), &a_full, a_thumb.as_ref().unwrap(), &source_memo, &c_memo];
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut keys: HashSet<Vec<u8>> = HashSet::new();
    for m in all {
        let caps = capabilities(m);
        assert!(!caps.is_empty());
        assert!(caps.iter().all(|cap| seen.insert(*cap)), "an object id or a read capability is shared");
        assert!(keys.insert(m.file_key().as_bytes().to_vec()), "a file key is shared");
    }
    assert_eq!((c_full.len(), c_full.kind(), c_memo.kind()), (photo.len() as u64, FileKind::Image, FileKind::Voice));

    run_until(&mut b.client, &mut b.feed, "bob's uploads", |cl| cl.pending_deposits() == 0 && sent.iter().all(|s| by_id(cl, s.conversation, s.message).is_some_and(|m| m.seq.is_some()))).await;
    assert_eq!(attachment_of(&view(&b.client, &by_id(&b.client, to_c, photo_c).unwrap())).flags, FORWARDED);

    run_until(&mut c, &mut c_feed, "carol has the copies", |cl| by_id(cl, c_from_b, photo_c).is_some() && by_id(cl, c_from_b, memo_c).is_some()).await;
    let got = by_id(&c, c_from_b, photo_c).unwrap();
    assert!(matches!(got.author, Author::Peer { .. }));
    let shown = attachment_of(&view(&c, &got));
    assert_eq!((shown.kind, shown.size, shown.has_thumbnail, shown.flags, shown.meta.album), (FileKind::Image, photo.len() as u64, true, FORWARDED, None));
    let json = serde_json::to_value(view(&c, &got)).unwrap();
    assert_eq!(json["content"]["flags"]["forwarded"], serde_json::json!(true));
    let shown = attachment_of(&view(&c, &by_id(&c, c_from_b, memo_c).unwrap()));
    assert_eq!((shown.kind, shown.duration_ms, shown.waveform, shown.flags), (FileKind::Voice, Some(3_000), Some(wave), FORWARDED));
    // Carol's manifests are Bob's new ones, never Alice's.
    let (carol_full, _) = manifests(&got);
    assert!(carol_full.file_key().as_bytes() == c_full.file_key().as_bytes());
    assert!(page(&c, c_from_b).iter().all(|m| m.id != photo_id && m.id != memo_id));

    for id in [photo_c, memo_c] {
        c.fetch_attachment(id, MediaPart::Full).unwrap();
    }
    run_until(&mut c, &mut c_feed, "carol's downloads", |cl| {
        [photo_c, memo_c].iter().all(|id| matches!(cl.attachment_state(*id).unwrap().full, MediaState::Checking { .. } | MediaState::Ready { .. }))
            && matches!(cl.attachment_state(photo_c).unwrap().thumbnail, Some(MediaState::Checking { .. } | MediaState::Ready { .. }))
    })
    .await;
    let mut carol_vault = Vault::default();
    assert!(carol_vault.read(&mut c, photo_c, MediaPart::Full) == photo);
    assert!(carol_vault.read(&mut c, photo_c, MediaPart::Thumbnail) == thumb);
    assert!(carol_vault.read(&mut c, memo_c, MediaPart::Full) == spoken);
    // Alice gets her photo back as Bob's forward, under another key.
    run_until(&mut a.client, &mut a.feed, "alice has the copy", |cl| by_id(cl, conversation(&a.contact), photo_a).is_some()).await;
    let back = by_id(&a.client, conversation(&a.contact), photo_a).unwrap();
    assert_eq!(attachment_of(&view(&a.client, &back)).flags, FORWARDED);
    assert!(manifests(&back).0.file_key().as_bytes() != source_full.file_key().as_bytes());
    for client in [&a.client, &b.client, &c] {
        let drops = client.diagnostics().drops;
        assert_eq!((drops.malformed, drops.attachments_refused, drops.attachments_unassigned), (0, 0, 0));
    }

    a.feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

/// A modified client sets the mark where it does not belong: on a text
/// with a view-once bit or an unknown bit, on a body of a schema that has
/// no marks, on a reaction, an edit, a delete, a timer change and a
/// receipt. Bob keeps reading, shows the mark only on texts and files,
/// and no reaction, edit, delete or timer of such a body takes effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mark_on_content_that_cannot_carry_it_breaks_nothing() {
    let planes = Planes::start(options()).await;
    let (mut a, mut b) = pair(&planes).await;
    let from_a = conversation(&b.contact);
    send(&mut a.client, &a.contact, "honest").await;
    sync_until(&mut b.client, &mut b.feed, "bob has the first text", |cl| received(cl, &b.contact, "honest")).await;
    let honest = by_text(&b.client, from_a, "honest").unwrap().id;
    let timer_before = b.client.expiry_timer(from_a).unwrap();

    let text = |body: &str| Text { body: body.into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: FORWARDED };
    let code = |t: ContentType| t.code();
    let unknown = MessageId::from_bytes([0x44; 16]);
    // Shown, marked: a marked text, and one that also claims to answer a
    // message Bob never had (the quote is unavailable).
    a.client.send_content(&a.contact, code(ContentType::Text), 2, content::text_body(&text("marked"))).await.unwrap();
    let reply = Text { reply_to: Some(unknown), thread_root: Some(unknown), ..text("marked reply") };
    a.client.send_content(&a.contact, code(ContentType::Text), 2, content::text_body(&reply)).await.unwrap();
    // Refused whole: bits a text cannot carry, marks under the schema
    // that has none.
    let with_bits = |body: &str, flags: u32| proto::encode(&proto::TextBody { body: body.into(), flags, ..Default::default() });
    a.client.send_content(&a.contact, code(ContentType::Text), 2, with_bits("view once text", 0b110)).await.unwrap();
    a.client.send_content(&a.contact, code(ContentType::Text), 2, with_bits("unknown bit", 0b1000_0010)).await.unwrap();
    a.client.send_content(&a.contact, code(ContentType::Text), 1, content::text_body(&text("old schema"))).await.unwrap();
    // The mark's field number on bodies that have no such field, and
    // those types under schema 2.
    let marked = |mut body: Vec<u8>| {
        // Field 3 (the flags of a text body), varint 2 (forwarded).
        body.extend_from_slice(&[0x18, 0x02]);
        body
    };
    let reaction = content::reaction_body(&qxp_core::model::Reaction { target: honest, emoji: Emoji::parse("👍").unwrap(), add: true });
    let edit = content::edit_body(&qxp_core::model::Edit { target: honest, body: "rewritten".into() });
    let delete = proto::encode(&proto::DeleteBody { targets: vec![honest.as_bytes().to_vec()] });
    for (t, body) in [(ContentType::Reaction, reaction), (ContentType::Edit, edit), (ContentType::Delete, delete)] {
        a.client.send_content(&a.contact, code(t), 2, body.clone()).await.unwrap();
        a.client.send_content(&a.contact, code(t), 2, marked(body.clone())).await.unwrap();
        a.client.send_content(&a.contact, code(t), 1, marked(body)).await.unwrap();
    }
    for t in [ContentType::ExpiryChange, ContentType::ReadReceipt, ContentType::Attachment, ContentType::Profile] {
        a.client.send_content(&a.contact, code(t), 2, marked(Vec::new())).await.unwrap();
        a.client.send_content(&a.contact, code(t), 1, marked(Vec::new())).await.unwrap();
    }
    send(&mut a.client, &a.contact, "after all that").await;
    // More deposits than Alice's wallet held: her maintenance refills it
    // and sends the ones that waited.
    sync_until(&mut a.client, &mut a.feed, "alice's deposits leave", |cl| cl.pending_deposits() == 0).await;
    sync_until(&mut b.client, &mut b.feed, "bob still reads", |cl| received(cl, &b.contact, "after all that")).await;

    let records = page(&b.client, from_a);
    let texts: Vec<&str> = records.iter().filter_map(MessageRecord::text).collect();
    assert_eq!(texts, ["honest", "marked", "marked reply", "after all that"]);
    for r in &records {
        let shown = view(&b.client, r);
        match &shown.content {
            AppContent::Text(t) => {
                assert_eq!(t.flags.forwarded, matches!(t.body.as_str(), "marked" | "marked reply"), "{}", t.body);
                assert!(!t.flags.view_once);
            }
            AppContent::Unsupported { .. } => {}
            other => panic!("unexpected content {other:?}"),
        }
    }
    // The first text is as Alice sent it: not edited, not deleted, no
    // reaction, and the timer did not move.
    let first = by_id(&b.client, from_a, honest).unwrap();
    assert_eq!((first.text(), first.edits.len(), first.reactions.len()), (Some("honest"), 0, 0));
    assert_eq!(b.client.expiry_timer(from_a).unwrap(), timer_before);
    let reply = by_text(&b.client, from_a, "marked reply").unwrap();
    assert!(matches!(view(&b.client, &reply).quote, Some(qxp_core::model::Quote::Unavailable { id }) if id == unknown));
    let drops = b.client.diagnostics().drops;
    assert!(drops.malformed >= 3, "{drops:?}");
    assert_eq!(drops.mls_refused, 0);

    // What Bob forwards from it is a clean text again.
    let (mut c, mut c_feed, c_contact, b_with_c) = third(&planes, &mut b, "carol").await;
    let sent = b.client.forward_message(text_only(reply.id), &[conversation(&b_with_c)]).await.unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut c, &mut c_feed, "carol has it", |cl| by_id(cl, conversation(&c_contact), sent[0].message).is_some()).await;
    let got = by_id(&c, conversation(&c_contact), sent[0].message).unwrap();
    assert_eq!((got.text(), got.reply_to(), got.thread()), (Some("marked reply"), None, got.id));

    a.feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

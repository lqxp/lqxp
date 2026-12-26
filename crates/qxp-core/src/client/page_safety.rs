//! Nothing a contact, a group member, a household device or this device
//! does may write a message page the next start refuses, and a page an
//! older version damaged costs what is damaged, never the account.
#![allow(clippy::unwrap_used, clippy::panic, clippy::cast_possible_truncation)]

use futures::FutureExt as _;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::bench::{self, NOW_MS};
use super::message_store::{decode_pages, encode_pages, readable_messages, MessagePage};
use super::groups::HeldGroup;
use super::polls::PollAction;
use super::state::{LateDelete, MessageStatus};
use super::{Client, ClientConfig};
use crate::bundle::{self, Audience, BundleKind, Carried, ReplicaIndex};
use crate::content;
use crate::feed::VerifiedItem;
use crate::group::invite::JoinReply;
use crate::group::{GroupDevice, LabelAt};
use crate::household::group::DeviceLeaf;
use crate::household::sync::ImportedConversation;
use crate::model::{
    AlbumRef, AppContent, Author, ContactKeyId, ContentType, ConversationId, Delete, Edit, EditRecord, Emoji, ExpiryChange, ExpiryTimer, GroupEvent, GroupKind, MediaMeta,
    MemberRef, MessageId, MessageRecord, PollCreate, Reaction, ReactionRecord, RecordExtras, SentId, Seq, StoreRepairs, StoredContent, StoredPart, Text, TextFormat,
};
use crate::message_id::{message_id, MessageAuthor};
use crate::seams::{OutgoingDeposit, SHELF};
use crate::signedconfig::ConfigFault;
use crate::translog::KtRole;
use crate::CoreError;

fn id(n: u8) -> MessageId {
    MessageId::from_bytes([n; 16])
}

fn sent(n: u8) -> SentId {
    SentId::from_bytes([n; 16])
}

/// What names the message `author` sent under `n` in a [`Pair`], whose
/// client is the inviter.
fn name(group_id: &[u8], author: Author, n: u8) -> MessageId {
    let side = if author == Author::Me { KtRole::Inviter } else { KtRole::Accepter };
    message_id(group_id, MessageAuthor::Side(side), sent(n))
}

fn emoji(n: u8) -> Emoji {
    Emoji::parse(Emoji::listed()[usize::from(n)]).unwrap()
}

fn text(body: &str, reply_to: Option<MessageId>) -> AppContent {
    AppContent::Text(Text { body: body.into(), format: TextFormat::Plain, reply_to, thread_root: reply_to, mentions: Vec::new(), everyone: false, flags: Default::default() })
}

fn record(conversation: ConversationId, author: Author, n: u8, content: StoredContent) -> MessageRecord {
    MessageRecord {
        id: id(n),
        conversation,
        author,
        content,
        sent_at_ms: NOW_MS,
        seq: Some(Seq(u64::from(n))),
        status: MessageStatus::Received,
        committed_at_ms: Some(NOW_MS),
        edits: Vec::new(),
        reactions: Vec::new(),
        expires_at_ms: None,
        extras: RecordExtras::default(),
    }
}

fn plain(body: &str) -> StoredContent {
    StoredContent::of(&text(body, None)).unwrap()
}

fn file() -> StoredContent {
    StoredContent::Attachment { full: StoredPart { manifest: vec![1, 2, 3], replica: Some(0) }, thumbnail: None }
}

fn described() -> RecordExtras {
    RecordExtras { meta: MediaMeta { alt_text: Some("a chart".into()), album: Some(AlbumRef { first: id(1), index: 0, count: 2 }) }, ..RecordExtras::default() }
}

/// A client with one contact, whose leaf is 1.
struct Pair {
    client: Client,
    group_id: Vec<u8>,
    conversation: ConversationId,
    seq: u64,
}

const PEER: Author = Author::Peer { leaf: 1, contact_key: ContactKeyId::from_bytes([1; 32]) };

impl Pair {
    fn new() -> Self {
        let mut client = bench::client().unwrap();
        let c = client.bench_conversation(1).unwrap();
        Self { client, group_id: c.group_id, conversation: c.conversation, seq: 0 }
    }

    /// `content` as MLS gives it once opened, under the message id `n`
    /// its sender chose.
    fn receive(&mut self, author: Author, n: u8, content: &AppContent) {
        self.receive_dated(author, n, content, NOW_MS);
    }

    fn receive_dated(&mut self, author: Author, n: u8, content: &AppContent, sent_at_ms: u64) {
        self.seq += 1;
        // Encoded under another id: a hostile client names its own message too.
        let (t, schema, body) = match content {
            AppContent::ExpiryChange(change) => (ContentType::ExpiryChange, 1, content::expiry_change_body(change)),
            other => content::encode_content(other, id(250)).unwrap(),
        };
        let mut app = content::app_message(t, schema, body, &id(n), sent_at_ms, None, None);
        app.counter = self.seq;
        let data = crate::proto::encode(&app);
        let leaf = if author == Author::Me { 2 } else { 1 };
        self.client.on_application(&self.group_id, (1, 0, leaf), author, &data, self.seq, NOW_MS).now_or_never().unwrap().unwrap();
    }

    fn name(&self, author: Author, n: u8) -> MessageId {
        name(&self.group_id, author, n)
    }

    fn records(&self) -> Vec<MessageRecord> {
        self.client.messages(&self.conversation.to_text())
    }

    /// Closed and opened again from what it saved.
    fn reopened(&mut self) -> Client {
        reopen(&mut self.client)
    }
}

fn reopen(client: &mut Client) -> Client {
    let pages = client.export_message_store().unwrap();
    let state = client.export_state().unwrap();
    let mut again = Client::new(client.config.clone(), Box::new(bench::Offline(bench::NOW_MS)), Some(&state)).unwrap();
    again.import_message_store(&pages).expect("the pages this client wrote load");
    again
}

#[test]
fn a_reaction_on_a_deleted_message_leaves_an_account_that_opens() {
    let mut p = Pair::new();
    p.receive(PEER, 1, &text("hello", None));
    p.receive(PEER, 2, &AppContent::Delete(Delete { targets: vec![p.name(PEER, 1)] }));
    p.receive(PEER, 3, &AppContent::Reaction(Reaction { target: p.name(PEER, 1), emoji: emoji(0), add: true }));
    let before = p.records();
    assert_eq!(p.reopened().messages(&p.conversation.to_text()), before);
    assert_eq!((&before[0].content, before[0].reactions.len()), (&StoredContent::Deleted, 0));
}

#[test]
fn an_edit_under_the_id_of_its_target_leaves_an_account_that_opens() {
    let mut p = Pair::new();
    let target = p.name(PEER, 1);
    p.client.store_message(MessageRecord { id: target, ..record(p.conversation, PEER, 1, plain("hello")) }).unwrap();
    p.receive(PEER, 1, &AppContent::Edit(Edit { target, body: "again".into() }));
    assert_eq!(p.client.drops.malformed, 1);
    let before = p.records();
    assert_eq!(p.reopened().messages(&p.conversation.to_text()), before);
    // The content rules refuse it on the way in; the store does too, whoever calls it.
    let edit = EditRecord { id: target, body: "again".into(), sent_at_ms: NOW_MS, seq: None, committed_at_ms: None };
    assert!(p.client.messages.apply_edit(p.conversation, PEER, &target, edit, NOW_MS).is_err());
}

#[test]
fn a_contact_that_takes_the_id_of_one_of_our_messages_leaves_an_account_that_opens() {
    let mut p = Pair::new();
    p.client.store_message(MessageRecord { id: p.name(Author::Me, 1), ..record(p.conversation, Author::Me, 1, plain("ours")) }).unwrap();
    p.receive(PEER, 1, &text("theirs", None));
    p.receive(PEER, 1, &AppContent::ExpiryChange(ExpiryChange { timer: ExpiryTimer::Hour1 }));
    let before = p.records();
    assert_eq!(p.reopened().messages(&p.conversation.to_text()), before);
    assert_eq!(before.iter().map(MessageRecord::text).collect::<Vec<_>>(), [Some("ours"), Some("theirs")]);
    assert_eq!(p.client.drops.duplicates, 1, "the contact's own second use of it");
}

/// Without its side a conversation names no message: what comes is dropped
/// under a counter of its own, nothing is sent, and the next one is read
/// once the side is there.
#[test]
fn a_message_of_a_conversation_without_its_side_is_dropped_and_counted() {
    let mut p = Pair::new();
    let kt = std::mem::take(&mut p.client.state.ext.kt);
    p.receive(PEER, 1, &text("lost", None));
    p.receive(Author::Me, 2, &text("lost too", None));
    assert!(p.records().is_empty());
    assert_eq!((p.client.drops.side_unknown, p.client.drops.malformed), (2, 0));
    assert!(p.client.new_message(p.conversation).is_err());
    p.client.state.ext.kt = kt;
    p.receive(PEER, 3, &text("read", None));
    assert_eq!(p.records().iter().map(MessageRecord::text).collect::<Vec<_>>(), [Some("read")]);
}

/// A history transfer from another device of the household: a damaged
/// record in it costs that record, not the conversation it joins.
#[test]
fn a_damaged_household_copy_keeps_the_conversation() {
    let mut p = Pair::new();
    p.receive(PEER, 1, &text("hello", None));
    let mut gone = record(p.conversation, PEER, 2, StoredContent::Deleted);
    gone.reactions.push(ReactionRecord { author: PEER, emoji: emoji(0) });
    let mut line = record(p.conversation, PEER, 3, StoredContent::ExpiryChange { timer: ExpiryTimer::Hour1 });
    line.expires_at_ms = Some(NOW_MS + 1);
    let unread = record(p.conversation, PEER, 4, StoredContent::Feature { content_type: 60_000, schema: 1, body: vec![1] });
    let peer_key = p.client.state.contacts[0].peer_ik;
    p.client.state.ext.imported_history.push(ImportedConversation { peer_key, source: "Pixel".into(), messages: vec![gone, line, unread] });
    p.client.merge_imported_history().unwrap();
    let before = p.records();
    assert_eq!(p.reopened().messages(&p.conversation.to_text()), before);
    assert_eq!(before.iter().map(|r| r.id).collect::<Vec<_>>(), [p.name(PEER, 1), id(2), id(3)]);
}

/// The state holds followed channels and history that waits for its
/// conversation: together they pass the 16 MiB the loader once took.
#[test]
fn a_large_state_opens() {
    let mut p = Pair::new();
    let messages = (0..12_000u32)
        .map(|n| {
            let mut m = record(p.conversation, PEER, 0, plain(&"\"".repeat(1_000)));
            m.id = MessageId::from_bytes(u128::from(n).to_be_bytes());
            m
        })
        .collect();
    p.client.state.ext.imported_history.push(ImportedConversation { peer_key: [9; 32], source: "Pixel".into(), messages });
    let state = p.client.export_state().unwrap();
    assert!(state.len() > 16 << 20, "{}", state.len());
    assert!(Client::new(p.client.config.clone(), Box::new(bench::Offline(bench::NOW_MS)), Some(&state)).is_ok());
}

/// Two clients in one group: `b` asked `requests` times, and joined by hand
/// (no network) for the first `joined` of them.
struct Group {
    a: Client,
    b: Client,
    conversation: ConversationId,
    /// Key packages of the requests not joined.
    requests: Vec<Vec<u8>>,
}

fn item(deposit: &OutgoingDeposit, seq: u64) -> VerifiedItem {
    VerifiedItem { seq, label: *deposit.label.as_bytes(), envelope: deposit.envelope.clone().try_into().unwrap(), checkpoint_ms: NOW_MS }
}

impl Group {
    fn new(requests: usize, joined: usize) -> Self {
        let (mut a, mut b) = (bench::client().unwrap(), bench::client().unwrap());
        let conversation = a.create_group("g", GroupKind::Classic).unwrap();
        let group_id = a.group_id(conversation).unwrap();
        let mut packages: Vec<_> = (0..requests).map(|_| b.group_key_package(&group_id, "b").unwrap()).collect();
        for (n, kp) in packages.drain(..joined).enumerate() {
            let (params, slot, accepts) = a.label_at();
            let today = a.today();
            let Client { provider, held_groups, .. } = &mut a;
            let device = &mut held_groups[0].device;
            let out = device.commit(provider, &[kp], &[], today).unwrap();
            device.seal_commit(provider, &out, sent(200), crate::bundle::ReplicaCount::ONE, NOW_MS, LabelAt { params: &params, slot, accepts }).unwrap();
            device.confirm_own_commit(provider, (n > 0).then_some(n as u64), NOW_MS).unwrap();
            let (welcome, tree, snapshot) = (out.welcome.unwrap(), device.export_tree().unwrap(), device.snapshot(NOW_MS).encode());
            let join = b.group_joins.remove(0);
            let leaf = DeviceLeaf::restore(&b.provider, &join.signature_public, join.identity.clone()).unwrap();
            let device = GroupDevice::join(&b.provider, leaf, &welcome, &tree, &snapshot, today, b.slots.large_class_devices()).unwrap();
            b.held_groups.push(HeldGroup {
                conversation,
                name: "g".into(),
                device,
                contact_key: join.contact_key.clone(),
                pending_seq: None,
                pending_welcome: None,
                invitations: Vec::new(),
                pending_snapshot: None,
            });
        }
        Self { a, b, conversation, requests: packages }
    }
}

#[test]
fn a_group_member_that_takes_a_known_message_id_leaves_an_account_that_opens() {
    let mut g = Group::new(1, 1);
    let device = &g.a.held_groups[0].device;
    let ours = device.message_id(device.own_member().unwrap(), sent(1));
    g.a.store_message(MessageRecord { id: ours, ..record(g.conversation, Author::Me, 1, plain("ours")) }).unwrap();
    for (seq, n, body) in [(10, 1, "taken"), (11, 2, "hello"), (12, 2, "hello twice")] {
        let (params, slot, accepts) = g.b.label_at();
        let Client { provider, held_groups, .. } = &mut g.b;
        let deposit = held_groups[0].device.encrypt(provider, &text(body, None), sent(n), NOW_MS, LabelAt { params: &params, slot, accepts }).unwrap();
        g.a.on_held_group_item(g.conversation, &item(&deposit, seq)).now_or_never().unwrap().unwrap();
    }
    let before = g.a.messages(&g.conversation.to_text());
    assert_eq!(reopen(&mut g.a).messages(&g.conversation.to_text()), before);
    assert_eq!(before.iter().map(MessageRecord::text).collect::<Vec<_>>(), [Some("ours"), Some("taken"), Some("hello")]);
    assert_eq!(g.a.drops.duplicates, 1, "the member's own second use of one");
}

/// The loader refuses a state of more than 256 groups: with that many held,
/// one more accepted request does not join, though everything in it is right.
#[test]
fn an_accepted_request_past_the_last_group_leaves_an_account_that_opens() {
    let mut g = Group::new(1, 0);
    while g.b.held_groups.len() < 256 {
        g.b.create_group("g", GroupKind::Classic).unwrap();
    }
    // The request was sent before the last group was made.
    let kp = g.requests.remove(0);
    let (params, slot, accepts) = g.a.label_at();
    let today = g.a.today();
    let Client { provider, held_groups, .. } = &mut g.a;
    let device = &mut held_groups[0].device;
    let out = device.commit(provider, &[kp], &[], today).unwrap();
    device.seal_commit(provider, &out, sent(200), crate::bundle::ReplicaCount::ONE, NOW_MS, LabelAt { params: &params, slot, accepts }).unwrap();
    device.confirm_own_commit(provider, None, NOW_MS).unwrap();
    let part = |kind, content: &[u8]| {
        let sealed = bundle::seal(kind, content, Audience { recipients: 1, max_replicas: bundle::ReplicaCount::ONE, ttl_hours: 24 }, NOW_MS).unwrap();
        SHELF.with_borrow_mut(|s| s.extend(sealed.chunks.iter().map(|c| (*c.object_id.as_bytes(), (c.upload().class, c.content.clone())))));
        sealed.carried(ReplicaIndex::new(0)).unwrap()
    };
    let welcome = part(BundleKind::Welcome, &out.welcome.unwrap());
    let tree = part(BundleKind::RatchetTree, &device.export_tree().unwrap());
    let snapshot = part(BundleKind::GroupSnapshot, &device.snapshot(NOW_MS).encode());
    let nonce = super::group_invites::join_nonce(&g.b.group_joins[0].contact_key).unwrap();
    let reply = JoinReply::Accepted { welcome, tree, snapshot, title: "g".into() }.seal(&nonce, LabelAt { params: &params, slot, accepts }).unwrap();
    g.b.on_join_reply(g.conversation, &item(&reply, 1)).now_or_never().unwrap().unwrap();
    assert!(g.b.group_joins.is_empty(), "the reply was read");
    let state = g.b.export_state().unwrap();
    let again = Client::new(g.b.config.clone(), Box::new(bench::Offline(bench::NOW_MS)), Some(&state)).map_err(|e| format!("{} groups: {e}", g.b.held_groups.len()));
    assert_eq!(again.map(|c| c.held_groups.len()), Ok(256));
}

/// A second request to join a group already joined is accepted too: the
/// reply is refused before anything of it is fetched.
#[test]
fn a_second_accepted_request_never_joins_a_group_twice() {
    let mut g = Group::new(2, 1);
    let (params, slot, accepts) = g.a.label_at();
    let part = || Carried::Inline(vec![1]);
    let reply = JoinReply::Accepted { welcome: part(), tree: part(), snapshot: part(), title: "g".into() };
    let nonce = super::group_invites::join_nonce(&g.b.group_joins[0].contact_key).unwrap();
    let reply = item(&reply.seal(&nonce, LabelAt { params: &params, slot, accepts }).unwrap(), 1);
    g.b.on_join_reply(g.conversation, &reply).now_or_never().unwrap().expect("the reply stops at the group already held");
    assert_eq!((g.b.held_groups.len(), g.b.group_joins.len(), g.b.drops.group_refused), (1, 0, 1));
}

/// One step: what happens, two message ids, who, and a choice.
type Step = (u8, u8, u8, u8, bool);

fn step(p: &mut Pair, group: ConversationId, (kind, a, b, who, flag): Step) {
    let author = [PEER, Author::Me, Author::Peer { leaf: 3, contact_key: ContactKeyId::from_bytes([1; 32]) }][usize::from(who % 3)];
    let place = if who % 2 == 0 { p.conversation } else { group };
    // A message this author sent, or one of either side.
    let (pair, of) = (p.group_id.clone(), [author, PEER, Author::Me][usize::from(b % 3)]);
    let id = |n: u8| name(&pair, of, n);
    let timer = if flag { ExpiryTimer::Hour1 } else { ExpiryTimer::Off };
    let reaction = Reaction { target: id(b), emoji: emoji(a % 70), add: flag };
    let any = |n: u8| {
        let content = match n % 7 {
            0 => plain("a text"),
            1 => file(),
            2 => StoredContent::Deleted,
            3 => StoredContent::ExpiryChange { timer },
            4 => StoredContent::Poll { poll: PollCreate { question: "When?".into(), options: vec!["mon".into(), "tue".into()], multi: flag, closes_at_day: None }, votes: Vec::new(), closed_at: None },
            5 => StoredContent::Unsupported { content_type: 99, schema: 1 },
            _ => StoredContent::Feature { content_type: 60_000, schema: 1, body: vec![n] },
        };
        MessageRecord { expires_at_ms: flag.then_some(NOW_MS + u64::from(n) + 1), extras: if flag { described() } else { RecordExtras::default() }, id: id(a), ..record(place, author, a, content) }
    };
    match kind {
        0..=2 => p.receive(author, a, &text("hello", flag.then(|| id(b)))),
        3 => p.receive(author, a, &AppContent::Edit(Edit { target: id(b), body: "changed".into() })),
        4 => p.receive(author, a, &AppContent::Reaction(reaction)),
        5 => p.receive(author, a, &AppContent::Delete(Delete { targets: vec![id(b), id(b + 1)] })),
        6 => p.receive(author, a, &AppContent::ExpiryChange(ExpiryChange { timer })),
        // Refused or stored, never half of it.
        7 | 8 => drop(p.client.store_message(any(b))),
        9 => {
            let seq = p.seq;
            let changes = [
                AppContent::Edit(Edit { target: id(b), body: "changed".into() }),
                AppContent::Reaction(reaction),
                AppContent::Delete(Delete { targets: vec![id(b)] }),
            ];
            for change in changes.into_iter().skip(usize::from(flag)) {
                p.client.on_group_change(place, author, id(a), NOW_MS, Seq(seq), NOW_MS, change).unwrap();
            }
        }
        10 => drop(p.client.messages.purge_expired(NOW_MS + u64::from(a))),
        11 => {
            if let Some(r) = p.client.messages.get_mut(place, &id(a)) {
                (r.extras.saved, r.extras.pinned) = (flag, !flag);
            }
        }
        12 => {
            let action = if flag { PollAction::Vote(1 << (b % 3)) } else { PollAction::Close };
            p.client.apply_poll_action(group, MemberRef(ContactKeyId::from_bytes([b; 32])), id(a), action, (u64::from(b), NOW_MS));
        }
        13 => {
            let mut copy = any(b);
            copy.reactions = vec![ReactionRecord { author, emoji: emoji(a) }; 1 + usize::from(who)];
            copy.edits = vec![EditRecord { id: id(b), body: if flag { String::new() } else { "copied".into() }, sent_at_ms: NOW_MS, seq: None, committed_at_ms: None }; usize::from(who)];
            let peer_key = p.client.state.contacts[0].peer_ik;
            p.client.state.ext.imported_history.push(ImportedConversation { peer_key, source: "Pixel".into(), messages: vec![copy.clone(), copy] });
            p.client.merge_imported_history().unwrap();
        }
        14 if flag => drop(p.client.delete_local(place, &[id(a), id(b)])),
        14 => drop(p.client.clear_history(place)),
        15 => p.client.own_expiry_committed(&id(a), u64::from(b), NOW_MS),
        16 => p.client.own_committed(&id(a), u64::from(b), NOW_MS + if flag { crate::content::EDIT_WINDOW_MS + 1 } else { 0 }),
        _ => p.client = p.reopened(),
    }
}

/// Any sequence of what can reach the store, hostile or not, leaves pages
/// the loader takes as they are, with the same content. Seeded: every run
/// draws the same sequences.
#[test]
fn any_history_opens_again_with_the_same_content() {
    let mut base = Pair::new();
    let group = base.client.create_group("g", GroupKind::Classic).unwrap();
    let state = base.client.export_state().unwrap();
    let config = Config { cases: 192, failure_persistence: None, ..Config::default() };
    let mut runner = TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &[22; 32]));
    let steps = proptest::collection::vec((0u8..18, 1u8..10, 1u8..10, 0u8..6, any::<bool>()), 1..60);
    runner
        .run(&steps, |steps| {
            let client = Client::new(base.client.config.clone(), Box::new(bench::Offline(bench::NOW_MS)), Some(&state)).unwrap();
            let mut p = Pair { client, group_id: base.group_id.clone(), conversation: base.conversation, seq: 0 };
            for s in steps {
                step(&mut p, group, s);
                let pages = p.client.export_message_store().unwrap();
                prop_assert!(decode_pages(&pages).is_ok(), "after {:?}", s);
            }
            let again = p.reopened();
            prop_assert_eq!(again.store_repairs(), StoreRepairs::default());
            for conversation in [p.conversation, group] {
                let conversation = conversation.to_text();
                prop_assert_eq!(again.messages(&conversation), p.client.messages(&conversation));
            }
            Ok(())
        })
        .unwrap();
}

/// What versions before this one wrote: the loader mends it, record by
/// record, and the rest of the page stays.
#[test]
fn a_page_an_older_version_damaged_is_mended() {
    let mut p = Pair::new();
    let c = p.conversation;
    let mut reacted = record(c, PEER, 1, StoredContent::Deleted);
    reacted.reactions.push(ReactionRecord { author: PEER, emoji: emoji(0) });
    let mut described_tombstone = record(c, PEER, 2, StoredContent::Deleted);
    described_tombstone.extras = described();
    let ours = record(c, Author::Me, 3, plain("ours"));
    let taken = record(c, PEER, 3, plain("theirs"));
    let mut edited = record(c, PEER, 4, plain("hello"));
    edited.edits.push(EditRecord { id: id(4), body: "x".into(), sent_at_ms: NOW_MS, seq: None, committed_at_ms: None });
    let unread = record(c, PEER, 5, StoredContent::Feature { content_type: 60_000, schema: 1, body: vec![1] });
    let whole = record(c, PEER, 6, plain("whole"));
    let taken_later = record(c, PEER, 3, plain("theirs, a page later"));
    let first = encode_pages(&[MessagePage { conversation: c, index: 0, records: vec![reacted, described_tombstone, ours.clone(), taken, edited, unread, whole.clone()] }]).unwrap();
    let second = encode_pages(&[MessagePage { conversation: c, index: 1, records: vec![taken_later, record(c, PEER, 7, plain("last"))] }]).unwrap();
    // The native client reads its files in any order.
    for order in [[&first, &second], [&second, &first]] {
        let state = p.client.export_state().unwrap();
        let mut client = Client::new(p.client.config.clone(), Box::new(bench::Offline(bench::NOW_MS)), Some(&state)).unwrap();
        for page in order {
            client.import_message_store(page).unwrap();
        }
        let kept = client.messages(&c.to_text());
        assert_eq!(kept.iter().map(|r| r.id).collect::<Vec<_>>(), [id(1), id(2), id(3), id(4), id(6), id(7)]);
        assert_eq!((&kept[2], &kept[4]), (&ours, &whole));
        assert!(kept[0].reactions.is_empty() && kept[1].extras.meta.is_empty() && kept[3].edits.is_empty());
        // Two of the three under id 3 were other messages, not copies: gone,
        // and counted so. Mended for good: what is saved next loads as it is.
        assert!(client.export_message_pages().unwrap().iter().all(|b| decode_pages(b.bytes.as_ref().unwrap()).is_ok()));
        assert_eq!(client.store_repairs(), StoreRepairs { repaired: 3, lost_messages: 3, unreadable_pages: 0 });
        let again = reopen(&mut client);
        assert_eq!((again.messages(&c.to_text()), again.store_repairs()), (kept, StoreRepairs::default()));
    }
}

/// A page that does not open costs its own messages. It stays in the vault
/// as it is, its place is never taken, and it goes with its conversation.
#[test]
fn a_page_that_cannot_be_read_is_left_alone() {
    let mut p = Pair::new();
    let c = p.conversation;
    let good = encode_pages(&[MessagePage { conversation: c, index: 0, records: vec![record(c, PEER, 1, plain("kept"))] }]).unwrap();
    p.client.import_message_page(c, 0, Some(&good)).unwrap();
    p.client.import_message_page(c, 1, None).unwrap();
    p.client.import_message_page(c, 2, Some(b"QXPM\x00\x09 of a newer version")).unwrap();
    // A conversation the state no longer has: its page goes, read or not.
    let gone = ConversationId::from_bytes([9; 16]);
    p.client.import_message_page(gone, 0, None).unwrap();
    assert_eq!(p.client.store_repairs(), StoreRepairs { repaired: 0, lost_messages: 0, unreadable_pages: 2 });
    p.receive(PEER, 2, &text("new", None));
    assert_eq!(p.records().iter().map(MessageRecord::text).collect::<Vec<_>>(), [Some("kept"), Some("new")]);
    let written = |client: &mut Client| -> Vec<_> { client.export_message_pages().unwrap().into_iter().map(|b| (b.conversation, b.index, b.bytes.is_some())).collect() };
    let mut expected = vec![(gone, 0, false), (c, 3, true)];
    expected.sort_unstable();
    assert_eq!(written(&mut p.client), expected);
    // Imported history rewrites the pages it can read only.
    let peer_key = p.client.state.contacts[0].peer_ik;
    let copy = record(c, PEER, 3, plain("from the phone"));
    p.client.state.ext.imported_history.push(ImportedConversation { peer_key, source: "Pixel".into(), messages: vec![copy] });
    p.client.merge_imported_history().unwrap();
    assert!(written(&mut p.client).iter().all(|(_, index, _)| ![1, 2].contains(index)));
    p.client.clear_history(c).unwrap();
    let erased = written(&mut p.client);
    assert!(erased.contains(&(c, 1, false)) && erased.contains(&(c, 2, false)) && p.records().is_empty());
}

/// A save the native client did not finish (one file at a time) may leave
/// more messages than a conversation holds: the oldest go.
#[test]
fn a_page_too_many_drops_the_oldest_messages() {
    let mut p = Pair::new();
    let c = p.conversation;
    let mut n = 0u128;
    for index in (0..6).rev() {
        let records = (0..200)
            .map(|i| {
                n += 1;
                let mut r = record(c, PEER, 1, plain(&format!("{index}/{i}")));
                r.id = MessageId::from_bytes(n.to_be_bytes());
                r
            })
            .collect();
        p.client.import_message_page(c, index, Some(&encode_pages(&[MessagePage { conversation: c, index, records }]).unwrap())).unwrap();
    }
    let kept = p.records();
    let gone = StoreRepairs { lost_messages: 200, ..StoreRepairs::default() };
    assert_eq!((kept.len(), kept[0].text(), p.client.store_repairs()), (1_000, Some("1/0"), gone));
}

/// A delete aimed at a message in an unreadable page waits for the page: a
/// contact's by the rules of any delete, a moderator's as it was checked.
#[test]
fn a_delete_waits_for_the_page_it_cannot_read() {
    let page = |c, records| encode_pages(&[MessagePage { conversation: c, index: 0, records }]).unwrap();
    let mut p = Pair::new();
    let c = p.conversation;
    let blob = page(c, vec![record(c, PEER, 1, plain("take it back")), record(c, Author::Me, 2, plain("ours")), record(c, PEER, 3, plain("kept"))]);
    p.client.import_message_page(c, 0, None).unwrap();
    p.receive(PEER, 9, &AppContent::Delete(Delete { targets: vec![id(1), id(2)] }));
    // Read by a newer version, after a start where it still was not.
    // Then, after a last start, from the page as that version saved it.
    for (page, seen) in [(None, 0), (Some(blob), 3), (None, 3)] {
        let saved = p.client.export_message_pages().unwrap().into_iter().find(|b| b.conversation == c).and_then(|b| b.bytes);
        let bytes = page.or(saved);
        let state = p.client.export_state().unwrap();
        let mut again = Client::new(p.client.config.clone(), Box::new(bench::Offline(bench::NOW_MS)), Some(&state)).unwrap();
        again.import_message_page(c, 0, bytes.as_deref()).unwrap();
        p.client = again;
        let kept = p.records();
        assert_eq!(kept.len(), seen);
        if let [first, second, third] = &kept[..] {
            assert_eq!((&first.content, second.text(), third.text()), (&StoredContent::Deleted, Some("ours"), Some("kept")));
        }
    }

    let mut g = Group::new(1, 1);
    let c = g.conversation;
    let blob = page(c, vec![record(c, PEER, 1, plain("against the rules")), record(c, PEER, 2, plain("kept"))]);
    g.b.import_message_page(c, 0, None).unwrap();
    let (params, slot, accepts) = g.a.label_at();
    let Client { provider, held_groups, .. } = &mut g.a;
    let event = AppContent::GroupEvent(GroupEvent::ModeratorDelete { targets: vec![id(1)] });
    let deposit = held_groups[0].device.encrypt(provider, &event, sent(9), NOW_MS, LabelAt { params: &params, slot, accepts }).unwrap();
    g.b.on_held_group_item(c, &item(&deposit, 10)).now_or_never().unwrap().unwrap();
    let state = g.b.export_state().unwrap();
    let mut again = Client::new(g.b.config.clone(), Box::new(bench::Offline(bench::NOW_MS)), Some(&state)).unwrap();
    again.import_message_page(c, 0, Some(&blob)).unwrap();
    assert_eq!(again.messages(&c.to_text()).iter().map(MessageRecord::text).collect::<Vec<_>>(), [Some("kept")]);
}

/// Without an unreadable page nothing is kept of a delete that finds no
/// message, and one contact cannot fill the state with them.
#[test]
fn deletes_that_wait_are_bounded() {
    let mut p = Pair::new();
    p.receive(PEER, 1, &AppContent::Delete(Delete { targets: vec![id(2)] }));
    assert!(p.client.state.ext.late_deletes.is_empty());
    p.client.import_message_page(p.conversation, 0, None).unwrap();
    for n in 0..80u8 {
        let targets = (0..16u8).map(|i| MessageId::from_bytes([[n; 8], [i; 8]].concat().try_into().unwrap())).collect();
        p.receive(PEER, 100 + n, &AppContent::Delete(Delete { targets }));
    }
    p.receive(Author::Me, 99, &AppContent::Delete(Delete { targets: vec![id(3)] }));
    let waiting = &p.client.state.ext.late_deletes;
    assert_eq!((waiting.len(), waiting.last().unwrap().target), (1_001, id(3)));
    p.client.clear_history(p.conversation).unwrap();
    p.client.export_message_pages().unwrap();
    assert!(p.client.state.ext.late_deletes.is_empty());
}

/// A start loads one page at a time: each looks for the deletes of its own
/// conversation only, or a thousand waiting ones cost every page a search.
#[test]
fn a_page_looks_for_the_deletes_of_its_own_conversation() {
    let mut p = Pair::new();
    let (c, other) = (p.conversation, ConversationId::from_bytes([9; 16]));
    let page = |c, record| encode_pages(&[MessagePage { conversation: c, index: 0, records: vec![record] }]).unwrap();
    p.client.import_message_page(c, 0, Some(&page(c, record(c, PEER, 1, plain("here"))))).unwrap();
    p.client.state.ext.late_deletes.push(LateDelete { conversation: c, target: id(1), by: None, at_ms: 0 });
    p.client.import_message_page(other, 0, Some(&page(other, record(other, PEER, 2, plain("elsewhere"))))).unwrap();
    assert_eq!((p.client.state.ext.late_deletes.len(), p.records().len()), (1, 1));
}

/// The date is the sender's word: a false one is replaced on the way in, and
/// one already stored neither stops the export nor the account.
#[test]
fn a_date_out_of_reach_never_stays() {
    let ahead = crate::group::MAX_CLOCK_LEAD_MS;
    let mut p = Pair::new();
    p.receive_dated(PEER, 1, &text("from a fast clock", None), NOW_MS + ahead);
    p.receive_dated(PEER, 2, &text("from nowhere", None), NOW_MS + ahead + 1);
    p.receive_dated(PEER, 3, &text("from the end of time", None), u64::MAX);
    p.receive_dated(PEER, 4, &AppContent::Edit(Edit { target: p.name(PEER, 1), body: "edited".into() }), u64::MAX);
    let kept = p.records();
    assert_eq!(kept.iter().map(|r| r.sent_at_ms).collect::<Vec<_>>(), [NOW_MS + ahead, NOW_MS, NOW_MS]);
    assert_eq!(kept[0].edits[0].sent_at_ms, NOW_MS);

    let c = p.conversation;
    let mut committed = record(c, PEER, 5, plain("stored before"));
    committed.sent_at_ms = u64::MAX;
    let mut never = record(c, PEER, 6, plain("no other date"));
    (never.sent_at_ms, never.committed_at_ms) = (1 << 60, None);
    let page = encode_pages(&[MessagePage { conversation: c, index: 1, records: vec![committed, never] }]).unwrap();
    let last = 253_402_300_799_999;
    assert_eq!(readable_messages(&page, NOW_MS).iter().map(|m| m.sent_at_ms).collect::<Vec<_>>(), [NOW_MS, last]);
    p.client.import_message_page(c, 1, Some(&page)).unwrap();
    assert_eq!(p.records()[3..].iter().map(|r| r.sent_at_ms).collect::<Vec<_>>(), [NOW_MS, last]);
}

/// The export of an account that does not open holds neither what has
/// disappeared since nor what could be seen once.
#[test]
fn the_export_leaves_out_what_must_be_gone() {
    let c = ConversationId::from_bytes([9; 16]);
    let expires = |n, at| MessageRecord { expires_at_ms: Some(at), ..record(c, PEER, n, plain(&format!("{n}"))) };
    let mut once = record(c, PEER, 4, plain("4"));
    once.extras.flags.view_once = true;
    let page = MessagePage { conversation: c, index: 0, records: vec![record(c, PEER, 1, plain("1")), expires(2, NOW_MS), expires(3, NOW_MS + 1), once] };
    let texts = readable_messages(&encode_pages(&[page]).unwrap(), NOW_MS);
    assert_eq!(texts.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(), ["1", "3"]);
}

/// A configuration this client refuses is the configuration's fault, never
/// said to be the account's.
#[test]
fn a_bad_configuration_is_not_a_damaged_account() {
    let mut p = Pair::new();
    let state = p.client.export_state().unwrap();
    let good = p.client.config.clone();
    let keys = |n: u8| (0..n).map(|_| good.checkpoint_key.clone()).collect::<Vec<_>>();
    let bad = [
        ClientConfig { witnesses: keys(3), witness_threshold: 2, ..good.clone() },
        ClientConfig { checkpoint_key: "not a key".into(), ..good.clone() },
        ClientConfig { log_key: "!".into(), ..good.clone() },
        ClientConfig { feed_id: good.feed_id + 1, ..good.clone() },
    ];
    for config in bad {
        let fault = Client::new(config, Box::new(bench::Offline(bench::NOW_MS)), Some(&state)).err();
        assert_eq!(fault, Some(CoreError::Config(ConfigFault::Invalid)));
    }
}

/// The account of `p2/alice.state` with one of its messages deleted, then
/// reacted to, as earlier versions saved it. The web client's own test
/// opens copies of these files (`client/src/qxp2/testing/fixtures`).
#[test]
fn the_damaged_account_of_the_web_test_opens() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/p2");
    let path = dir.with_file_name("pages").join("reacted-tombstone.messages");
    if !path.exists() && std::env::var_os("QXP_WRITE_P2_FIXTURES").is_some() {
        let mut pages = decode_pages(&std::fs::read(dir.join("alice.messages")).unwrap()).unwrap();
        let r = &mut pages[0].records[3];
        r.content = StoredContent::Deleted;
        r.reactions = vec![ReactionRecord { author: Author::Me, emoji: emoji(0) }];
        std::fs::write(&path, encode_pages(&pages).unwrap()).unwrap();
    }
    let config: ClientConfig = serde_json::from_slice(&std::fs::read(dir.join("client-config.json")).unwrap()).unwrap();
    let config = ClientConfig { witnesses: vec![config.checkpoint_key.clone()], witness_threshold: 1, ..config };
    let mut client = Client::new(config, Box::new(bench::Offline(bench::NOW_MS)), Some(&std::fs::read(dir.join("alice.state")).unwrap())).unwrap();
    client.import_message_store(&std::fs::read(&path).unwrap()).unwrap();
    let conversation = client.contacts()[0].id.clone();
    assert_eq!(client.messages(&conversation).iter().filter(|r| r.content == StoredContent::Deleted).count(), 1);
    assert!(client.messages(&conversation).len() > 20);
    assert_eq!(client.store_repairs().repaired, 1);
    let texts = readable_messages(&std::fs::read(&path).unwrap(), NOW_MS);
    assert_eq!((texts[0].from_me, texts[0].text.as_str()), (true, "alice 01"));
}

/// A badge gift through the client: kept, never searched, forwarded or
/// carried to another device with its code; refused or old, it keeps the
/// names only.
#[test]
fn a_badge_gift_keeps_no_code_it_has_no_use_for() {
    use crate::model::{BadgeGift, GiftCode, GiftItem, GIFT_LIFETIME_MS};
    let mut p = Pair::new();
    let gift = AppContent::BadgeGift(BadgeGift { items: vec![GiftItem { badge: "bug-hunter".into(), code: Some(GiftCode([0x5a; 16])) }], open: true });
    p.receive(PEER, 1, &gift);
    p.receive(Author::Me, 2, &gift);
    p.receive_dated(PEER, 3, &gift, NOW_MS - GIFT_LIFETIME_MS);
    p.client.purge_expired();
    let open = |p: &Pair| -> Vec<bool> {
        p.records().iter().map(|r| matches!(&r.content, StoredContent::BadgeGift { items } if items.iter().any(|i| i.1.is_some()))).collect()
    };
    assert_eq!(open(&p), [true, false, false]);
    let copies = p.client.transfer_content("phone").unwrap();
    let copies: Vec<_> = copies.history.iter().flat_map(|h| &h.messages).collect();
    assert_eq!(copies.len(), 3);
    assert!(!postcard::to_allocvec(&copies).unwrap().windows(16).any(|w| w == [0x5a; 16]));
    assert!(p.client.forward_info(p.name(PEER, 1)).is_err());
    assert!(p.records().iter().all(|r| r.text().is_none()));
    p.client.refuse_badge_gift(p.conversation, p.name(PEER, 1)).unwrap();
    assert_eq!(open(&p), [false, false, false]);
    let conversation = p.client.contacts()[0].id.clone();
    assert!(p.reopened().messages(&conversation).iter().all(|r| matches!(&r.content, StoredContent::BadgeGift { items } if items[0].1.is_none())));
    assert_eq!(p.client.refuse_badge_gift(p.conversation, id(99)), Err(CoreError::NotFound));
}

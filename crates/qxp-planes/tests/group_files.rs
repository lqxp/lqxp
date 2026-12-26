//! Files in group chats on the real planes: one encrypted file, sealed for
//! the members of the moment, under the rules a text of the group follows.
//!
//! Refusals first: a locked chat, a mute and the slow mode hold at home
//! and against a modified client; who joins later or was removed gets
//! nothing. Then what an upload does when the group changes under it, a
//! reload, deletions, the timer, and the copies and forwards.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use common::objects::ObjectRelay;
use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::attachment::strip_metadata;
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::forward::ForwardSource;
use qxp_core::client::{Client, ClientConfig, MessageStatus};
use qxp_core::model::{
    ConversationId, ExpiryTimer, FileKind, GroupKind, GroupPolicyChange, GroupView, MediaFailure, MediaId, MediaPart, MediaState,
    MessageId, MessageRecord, NetworkInfo, NetworkKind, OutgoingAttachment, OutgoingContent, SharedMediaKind,
    SharedMediaQuery, StoredContent, SentId,
};
use qxp_core::CoreError;
use qxp_planes::keys::PosteKeys;
use qxp_wire::op;

/// 200 KB: 4 chunks a copy.
const FILE_LEN: usize = 200_000;

async fn planes() -> Planes {
    Planes::start(Options { checkpoint_push_ms: 500, tokens_per_minute: 100_000, ..Options::default() }).await
}

fn config(planes: &Planes) -> ClientConfig {
    let mut config = planes.client_config();
    config.join_batch_ms = 500;
    config
}

/// A member on mobile data: only a preview comes without a tap.
struct Member {
    client: Client,
    feed: FeedConn,
    vault: HashMap<(MediaId, u32), Vec<u8>>,
}

impl Member {
    async fn new(config: ClientConfig, login: &str) -> Self {
        let mut client = Client::new(config, NativePlatform::boxed(), None).unwrap();
        client.register(login, "a long enough password", login).await.unwrap();
        client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
        let feed = client.connect_feed().await.unwrap();
        Self { client, feed, vault: HashMap::new() }
    }

    /// Transfers, maintenance and feed, as the platform runs them.
    async fn until(&mut self, what: &str, done: impl Fn(&Client) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !done(&self.client) {
            assert!(Instant::now() < deadline, "timed out waiting for: {what}; {:?}", self.client.diagnostics());
            self.load();
            while matches!(self.client.transfer_step().await, Ok(true)) {}
            self.client.maintenance().await.ok();
            if matches!(self.client.sync_feed(&mut self.feed, 200).await.unwrap(), FeedStatus::Reconnect) {
                self.feed = self.client.connect_feed().await.unwrap();
            }
        }
        self.store();
    }

    fn store(&mut self) {
        for blob in self.client.export_media_blobs() {
            match blob.bytes {
                Some(bytes) => {
                    self.vault.insert((blob.media, blob.piece), bytes);
                }
                None => self.vault.retain(|(media, _), _| *media != blob.media),
            }
        }
    }

    /// Hands back the bytes of our uploads this session does not have.
    fn load(&mut self) {
        self.store();
        while let Some(next) = self.client.next_stalled_upload() {
            for copy in std::iter::once(next.full).chain(next.thumbnail) {
                for piece in 0..copy.pieces {
                    let blob = self.vault.get(&(copy.media, piece)).map(Vec::as_slice);
                    self.client.load_upload_piece(next.message, copy.media, piece, blob).unwrap();
                }
            }
        }
    }

    /// The app is closed and opened again.
    async fn reload(&mut self, config: ClientConfig) {
        self.store();
        let (state, pages) = (self.client.export_state().unwrap(), self.client.export_message_store().unwrap());
        self.client.close_connections().await;
        self.client = Client::new(config, NativePlatform::boxed(), Some(&state)).unwrap();
        self.client.import_message_store(&pages).unwrap();
        self.feed = self.client.connect_feed().await.unwrap();
    }

    /// The app is killed, and opened again without a network.
    fn reload_offline(&mut self, config: ClientConfig) {
        self.store();
        let (state, pages) = (self.client.export_state().unwrap(), self.client.export_message_store().unwrap());
        self.client = Client::new(config, NativePlatform::boxed(), Some(&state)).unwrap();
        self.client.import_message_store(&pages).unwrap();
    }

    fn full(&self, id: MessageId) -> MediaState {
        self.client.attachment_state(id).unwrap().full
    }

    fn open(&mut self, media: MediaId, pieces: u32) -> Vec<u8> {
        (0..pieces).flat_map(|p| self.client.open_media_piece(media, p, self.vault.get(&(media, p)).map(Vec::as_slice)).unwrap().to_vec()).collect()
    }

    /// The tap: the bytes of a received file.
    async fn read(&mut self, id: MessageId) -> Vec<u8> {
        self.client.fetch_attachment(id, MediaPart::Full).unwrap();
        self.until("the file", |c| matches!(c.attachment_state(id).unwrap().full, MediaState::Ready { .. } | MediaState::Checking { .. })).await;
        if let MediaState::Checking { media, pieces } = self.full(id) {
            let blobs: Vec<u8> = (0..pieces).flat_map(|p| self.vault[&(media, p)].clone()).collect();
            self.client.check_media(media, &blobs).unwrap();
        }
        let MediaState::Ready { media, pieces, .. } = self.full(id) else { panic!("{:?}", self.full(id)) };
        self.open(media, pieces)
    }
}

fn view(client: &Client, group: ConversationId) -> Option<GroupView> {
    client.groups().into_iter().find(|g| g.conversation == group)
}

fn record(client: &Client, group: ConversationId, id: MessageId) -> Option<MessageRecord> {
    client.message_page(group, None, 200).unwrap_or_default().into_iter().find(|m| m.id == id)
}

fn sent(client: &Client, group: ConversationId, id: MessageId) -> bool {
    record(client, group, id).is_some_and(|m| m.seq.is_some())
}

fn has_text(client: &Client, group: ConversationId, text: &str) -> bool {
    client.message_page(group, None, 200).is_ok_and(|page| page.iter().any(|m| !m.from_me() && m.text() == Some(text)))
}

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

fn data(seed: u8) -> Vec<u8> {
    let mut x = u32::from(seed) | 0x100;
    (0..FILE_LEN)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

fn file() -> OutgoingAttachment {
    OutgoingAttachment { kind: FileKind::File, mime: "application/octet-stream".into(), name: Some("notes.bin".into()), waveform: None }
}

fn photo() -> Vec<u8> {
    strip_metadata(include_bytes!("../../qxp-core/tests/data/media/gps-orient6.jpg")).unwrap()
}

fn preview() -> Vec<u8> {
    strip_metadata(include_bytes!("../../qxp-core/tests/data/media/meta.png")).unwrap()
}

async fn join(owner: &mut Member, joiner: &mut Member, group: ConversationId, name: &str) {
    let link = owner.client.create_group_invite(group, 0, false, 1).await.unwrap();
    let devices = view(&owner.client, group).unwrap().devices;
    joiner.client.join_group_by_link(&link, name).await.unwrap();
    sync_until(&mut owner.client, &mut owner.feed, "joiner added", |c| view(c, group).unwrap().devices == devices + 1).await;
    owner.client.maintenance().await.unwrap();
    sync_until(&mut joiner.client, &mut joiner.feed, "joiner in the group", |c| view(c, group).is_some_and(|v| !v.removed)).await;
}

async fn sees(member: &mut Member, what: &str, group: ConversationId, seen: impl Fn(&GroupView) -> bool) {
    sync_until(&mut member.client, &mut member.feed, what, |c| view(c, group).is_some_and(|v| seen(&v))).await;
}

/// As [`sees`], reading the feed alone: maintenance would move chunks too.
async fn hears(member: &mut Member, group: ConversationId, seen: impl Fn(&GroupView) -> bool) {
    listens(member, |c| view(c, group).is_some_and(|v| seen(&v))).await;
}

async fn listens(member: &mut Member, done: impl Fn(&Client) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !done(&member.client) {
        assert!(Instant::now() < deadline, "timed out; {:?}", member.client.diagnostics());
        if matches!(member.client.sync_feed(&mut member.feed, 200).await.unwrap(), FeedStatus::Reconnect) {
            member.feed = member.client.connect_feed().await.unwrap();
        }
    }
}

/// `writer` writes `marker`; once `reader` has it, it read everything
/// deposited before.
async fn reads_past(writer: &mut Member, reader: &mut Member, group: ConversationId, marker: &str) {
    writer.client.send(group, say(marker)).await.unwrap();
    writer.until("the marker leaves", |c| c.pending_deposits() == 0).await;
    sync_until(&mut reader.client, &mut reader.feed, marker, |c| has_text(c, group, marker)).await;
}

fn puts(relay: &ObjectRelay) -> usize {
    relay.seen().iter().filter(|s| s.op == op::OBJECT_PUT).count()
}

/// Objects put more than once. A change of the group puts objects too, so
/// a count of puts says nothing across one.
fn put_twice(relay: &ObjectRelay) -> usize {
    let ids: Vec<[u8; 32]> = relay.seen().iter().filter(|s| s.op == op::OBJECT_PUT).map(|s| s.id).collect();
    ids.len() - ids.iter().collect::<HashSet<_>>().len()
}

async fn relay(planes: &Planes) -> ObjectRelay {
    let keys = PosteKeys::load(&planes.key_dir, false).unwrap();
    ObjectRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await
}

/// Lock, slow mode and mute: refused at home before anything goes to the
/// server, hidden and counted when a modified client sends anyway.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_does_not_pass_the_lock_the_slow_mode_or_a_mute() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let mut through_relay = config(&planes);
    through_relay.poste_rpc_url = relay.url.clone();
    let mut alice = Member::new(config(&planes), "alice").await;
    let mut bob = Member::new(through_relay, "bob").await;
    let mut mallory = Member::new(config(&planes), "mallory").await;
    let group = alice.client.create_group("Rope", GroupKind::Classic).unwrap();
    join(&mut alice, &mut bob, group, "Bob").await;
    join(&mut alice, &mut mallory, group, "Mallory").await;
    sees(&mut bob, "bob sees mallory", group, |v| v.devices == 3).await;
    mallory.client.ignore_group_checks(group).unwrap();

    alice.client.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    for m in [&mut alice, &mut bob, &mut mallory] {
        sees(m, "locked", group, |v| v.locked).await;
    }
    let before = puts(&relay);
    assert_eq!(bob.client.send_attachment(group, file(), data(1), None).unwrap_err(), CoreError::Conflict("the chat is locked"));
    assert!(!bob.client.transfer_step().await.unwrap());
    assert_eq!(puts(&relay), before, "nothing stored for a refused file");
    let locked_out = mallory.client.send_attachment(group, file(), data(2), None).unwrap();
    mallory.until("mallory's file", |c| sent(c, group, locked_out)).await;
    reads_past(&mut alice, &mut bob, group, "lock marker").await;
    assert!(record(&bob.client, group, locked_out).is_none());
    assert_eq!(bob.client.diagnostics().drops.group_hidden, 1);

    let slow = GroupPolicyChange { locked: Some(false), slow_mode_seconds: Some(600), ..GroupPolicyChange::default() };
    alice.client.set_group_policy(group, slow).await.unwrap();
    for m in [&mut alice, &mut bob, &mut mallory] {
        sees(m, "slowed", group, |v| !v.locked && v.slow_mode_s == 600).await;
    }
    let first = bob.client.send_attachment(group, file(), data(3), None).unwrap();
    // One on its way counts before it is sent.
    assert_eq!(bob.client.send_attachment(group, file(), data(4), None).unwrap_err(), CoreError::Conflict("slow mode"));
    bob.until("bob's file", |c| sent(c, group, first)).await;
    assert_eq!(bob.client.send_attachment(group, file(), data(4), None).unwrap_err(), CoreError::Conflict("slow mode"));
    assert!(matches!(bob.client.send(group, say("a text counts too")).await, Err(CoreError::Conflict(_))));
    let slow_one = mallory.client.send_attachment(group, file(), data(5), None).unwrap();
    mallory.until("mallory's first", |c| sent(c, group, slow_one)).await;
    let slow_two = mallory.client.send_attachment(group, file(), data(6), None).unwrap();
    mallory.until("mallory's second", |c| sent(c, group, slow_two)).await;
    reads_past(&mut alice, &mut bob, group, "slow marker").await;
    assert!(record(&bob.client, group, slow_one).is_some() && record(&bob.client, group, slow_two).is_none());
    assert_eq!(bob.client.diagnostics().drops.group_hidden, 2);

    let who = mallory.client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member;
    alice.client.mute_group_member(group, who, Some(qxp_planes::now_ms() + 600_000)).await.unwrap();
    reads_past(&mut alice, &mut bob, group, "mute sent").await;
    // A forward: the marked body (schema 2) a view-once file has too.
    let source = ForwardSource { message: slow_one, data: Some(data(5)), thumbnail: None };
    let muted = mallory.client.forward_message(source, &[group]).await.unwrap()[0].message;
    mallory.until("mallory's muted file", |c| sent(c, group, muted)).await;
    reads_past(&mut alice, &mut bob, group, "mute marker").await;
    assert!(record(&bob.client, group, muted).is_none());
    assert_eq!(bob.client.diagnostics().drops.group_hidden, 3);
    planes.cleanup().await;
}

/// Bob joins after the first file and is removed while the last one goes
/// up: he has the one between, and no trace or key of the two others. The
/// group changes during both uploads and nothing is put twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_joins_later_or_was_removed_gets_no_file_and_nothing_goes_up_twice() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let mut through_relay = config(&planes);
    through_relay.poste_rpc_url = relay.url.clone();
    let mut alice = Member::new(through_relay, "alice").await;
    let mut bob = Member::new(config(&planes), "bob").await;
    let mut carol = Member::new(config(&planes), "carol").await;
    let group = carol.client.create_group("Rope", GroupKind::Classic).unwrap();
    join(&mut carol, &mut alice, group, "Alice").await;
    let old = alice.client.send_attachment(group, file(), data(1), None).unwrap();
    alice.until("the old file", |c| sent(c, group, old)).await;
    carol.until("carol has it", |c| record(c, group, old).is_some()).await;

    // Carol lets Bob in in the middle of an upload: he is in the group when
    // the message is sealed, before he read his welcome, so he gets it.
    let between = alice.client.send_attachment(group, file(), data(2), None).unwrap();
    assert!(alice.client.transfer_step().await.unwrap());
    let link = carol.client.create_group_invite(group, 0, false, 1).await.unwrap();
    bob.client.join_group_by_link(&link, "Bob").await.unwrap();
    sees(&mut carol, "bob added", group, |v| v.devices == 3).await;
    carol.client.maintenance().await.unwrap();
    hears(&mut alice, group, |v| v.devices == 3).await;
    assert!(!sent(&alice.client, group, between));
    alice.until("the file between leaves", |c| sent(c, group, between)).await;
    sees(&mut bob, "bob in the group", group, |v| !v.removed).await;
    for m in [&mut bob, &mut carol] {
        m.until("the file between", |c| record(c, group, between).is_some()).await;
        assert_eq!(m.read(between).await, data(2));
    }
    assert!(record(&bob.client, group, old).is_none());
    assert_eq!(bob.client.fetch_attachment(old, MediaPart::Full).unwrap_err(), CoreError::NotFound);

    // Removed while the next one goes up. Two readers: two copies.
    let who = bob.client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member;
    let new = alice.client.send_attachment(group, file(), data(3), None).unwrap();
    assert!(alice.client.transfer_step().await.unwrap());
    carol.client.remove_group_member(group, who).await.unwrap();
    sees(&mut carol, "bob is out", group, |v| v.devices == 2).await;
    hears(&mut alice, group, |v| v.devices == 2).await;
    assert!(!sent(&alice.client, group, new));
    alice.until("the new file", |c| sent(c, group, new)).await;
    carol.until("carol has the new one", |c| record(c, group, new).is_some()).await;
    assert_eq!(carol.read(new).await, data(3));
    sync_until(&mut bob.client, &mut bob.feed, "bob knows he is out", |c| view(c, group).is_some_and(|v| v.removed)).await;
    bob.client.maintenance().await.ok();
    assert!(record(&bob.client, group, new).is_none());
    assert_eq!(bob.client.send_attachment(group, file(), data(4), None).unwrap_err(), CoreError::NotFound);

    // Every put stored another object.
    let ids: Vec<[u8; 32]> = relay.seen().iter().filter(|s| s.op == op::OBJECT_PUT).map(|s| s.id).collect();
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len(), "an object was put twice");
    planes.cleanup().await;
}

/// The chat is locked while Bob's file goes up: the upload stops, Bob is
/// told, and a retry once it is open again puts only what was missing. A
/// reload in between loses nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_the_group_stops_is_kept_told_and_goes_on_after_a_reload() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let mut through_relay = config(&planes);
    through_relay.poste_rpc_url = relay.url.clone();
    let mut alice = Member::new(config(&planes), "alice").await;
    let mut bob = Member::new(through_relay.clone(), "bob").await;
    let group = alice.client.create_group("Rope", GroupKind::Classic).unwrap();
    join(&mut alice, &mut bob, group, "Bob").await;

    let before = puts(&relay);
    let id = bob.client.send_attachment(group, file(), data(1), None).unwrap();
    assert!(bob.client.transfer_step().await.unwrap());
    alice.client.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    sees(&mut alice, "locked", group, |v| v.locked).await;
    hears(&mut bob, group, |v| v.locked).await;
    bob.until("bob is told", |c| matches!(c.attachment_state(id).unwrap().full, MediaState::Failed { .. })).await;
    assert_eq!(puts(&relay) - before, 1, "the upload stopped where it was");
    assert_eq!(record(&bob.client, group, id).unwrap().status, MessageStatus::Pending);
    // Refused files do not hold back the others, nor spin.
    assert!(!bob.client.transfer_step().await.unwrap());

    // A reload: the bytes come back from our own encrypted copy.
    bob.reload(through_relay).await;
    assert!(matches!(bob.full(id), MediaState::Failed { .. }), "still told after a reload");
    assert!(bob.client.stalled_uploads().is_empty(), "stopped: it waits for him, not for its bytes");

    alice.client.set_group_policy(group, GroupPolicyChange { locked: Some(false), ..GroupPolicyChange::default() }).await.unwrap();
    sees(&mut alice, "open", group, |v| !v.locked).await;
    sees(&mut bob, "open", group, |v| !v.locked).await;
    assert!(matches!(bob.full(id), MediaState::Failed { .. }), "nothing goes before the retry");
    bob.client.fetch_attachment(id, MediaPart::Full).unwrap();
    assert_eq!(bob.client.stalled_uploads(), [id]);
    bob.until("the retry", |c| sent(c, group, id)).await;
    assert_eq!(puts(&relay) - before, 4, "four chunks, each put once");
    alice.until("alice has it", |c| record(c, group, id).is_some()).await;
    assert_eq!(alice.read(id).await, data(1));
    planes.cleanup().await;
}

/// Bob is removed while his file goes up: that upload goes, he is told, and
/// the file behind it leaves without a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_refused_for_good_does_not_hold_back_the_next() {
    let planes = planes().await;
    let mut alice = Member::new(config(&planes), "alice").await;
    let mut bob = Member::new(config(&planes), "bob").await;
    let left = alice.client.create_group("Rope", GroupKind::Classic).unwrap();
    let kept = alice.client.create_group("Anvil", GroupKind::Classic).unwrap();
    join(&mut alice, &mut bob, left, "Bob").await;
    join(&mut alice, &mut bob, kept, "Bob").await;
    let lost = bob.client.send_attachment(left, file(), data(1), None).unwrap();
    let next = bob.client.send_attachment(kept, file(), data(2), None).unwrap();
    assert!(bob.client.transfer_step().await.unwrap());
    let who = bob.client.group_members(left).unwrap().into_iter().find(|m| m.me).unwrap().member;
    alice.client.remove_group_member(left, who).await.unwrap();
    sees(&mut alice, "bob is out", left, |v| v.devices == 1).await;
    while view(&bob.client, left).is_some_and(|v| !v.removed) {
        if matches!(bob.client.sync_feed(&mut bob.feed, 200).await.unwrap(), FeedStatus::Reconnect) {
            bob.feed = bob.client.connect_feed().await.unwrap();
        }
    }
    bob.until("the next file leaves", |c| sent(c, kept, next)).await;
    let told = serde_json::to_value(bob.full(lost)).unwrap();
    assert_eq!((&told["state"], &told["failure"]), (&"failed".into(), &"notSent".into()));
    assert!(bob.client.stalled_uploads().is_empty());
    alice.until("alice has the next", |c| record(c, kept, next).is_some()).await;
    assert_eq!(alice.read(next).await, data(2));
    planes.cleanup().await;
}

/// The slow mode begins while a file goes up, or a member asks to leave
/// before the last chunk is stored: the message waits, nothing is put
/// again. Alice, who admits the new member, is the one who uploads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_upload_waits_for_the_slow_mode_and_for_a_pending_change() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let mut through_relay = config(&planes);
    through_relay.poste_rpc_url = relay.url.clone();
    let mut alice = Member::new(through_relay.clone(), "alice").await;
    let mut bob = Member::new(through_relay, "bob").await;
    let mut carol = Member::new(config(&planes), "carol").await;
    let group = alice.client.create_group("Rope", GroupKind::Classic).unwrap();
    join(&mut alice, &mut bob, group, "Bob").await;

    // Alice's file is half stored when she lets Carol in.
    let id = alice.client.send_attachment(group, file(), data(1), None).unwrap();
    for _ in 0..2 {
        assert!(alice.client.transfer_step().await.unwrap());
    }
    join(&mut alice, &mut carol, group, "Carol").await;
    alice.until("alice's file", |c| sent(c, group, id)).await;
    assert_eq!(put_twice(&relay), 0, "each chunk once");
    bob.until("bob has it", |c| record(c, group, id).is_some()).await;
    assert_eq!(bob.read(id).await, data(1));

    // Carol asks to leave: until someone commits it, nobody can seal. The
    // last chunks are stored meanwhile. Two readers: two copies of four.
    let id = alice.client.send_attachment(group, file(), data(2), None).unwrap();
    for _ in 0..3 {
        assert!(alice.client.transfer_step().await.unwrap());
    }
    carol.client.leave_group(group).await.unwrap();
    bob.client.send(group, say("after she asked")).await.unwrap();
    listens(&mut alice, |c| has_text(c, group, "after she asked")).await;
    let stored = puts(&relay);
    while alice.client.transfer_step().await.unwrap() {}
    assert_eq!(puts(&relay) - stored, 5, "only the chunks that were missing");
    assert!(!sent(&alice.client, group, id), "her leaving holds the message");
    assert!(!matches!(alice.full(id), MediaState::Failed { .. }));
    alice.until("alice's second file", |c| sent(c, group, id)).await;
    sees(&mut bob, "carol is out", group, |v| v.devices == 2).await;

    // The slow mode begins while Bob's file goes up, then he writes: the
    // file is his second post.
    let id = bob.client.send_attachment(group, file(), data(3), None).unwrap();
    assert!(bob.client.transfer_step().await.unwrap());
    let slow = GroupPolicyChange { slow_mode_seconds: Some(600), ..GroupPolicyChange::default() };
    alice.client.set_group_policy(group, slow).await.unwrap();
    hears(&mut bob, group, |v| v.slow_mode_s == 600).await;
    bob.client.send(group, say("first")).await.unwrap();
    listens(&mut bob, |c| c.pending_deposits() == 0).await;
    for _ in 0..20 {
        let _ = bob.client.transfer_step().await;
    }
    assert!(!sent(&bob.client, group, id), "the slow mode holds the message");
    assert_eq!(bob.client.pending_deposits(), 0, "nor is it queued");
    assert!(!matches!(bob.full(id), MediaState::Failed { .. }));
    // Alice must have read her own change, or undoing it changes nothing.
    sees(&mut alice, "slowed", group, |v| v.slow_mode_s == 600).await;
    let open = GroupPolicyChange { slow_mode_seconds: Some(0), ..GroupPolicyChange::default() };
    alice.client.set_group_policy(group, open).await.unwrap();
    sees(&mut alice, "open", group, |v| v.slow_mode_s == 0).await;
    bob.until("bob's file", |c| sent(c, group, id)).await;
    assert_eq!(put_twice(&relay), 0, "nothing put again");
    planes.cleanup().await;
}

/// Prepared for one reader, finished when there are three: the read limits
/// of the copy no longer do. It is given up, the server keeps nothing of
/// it, and the next file leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_that_outgrew_a_file_gives_it_up() {
    let planes = planes().await;
    let mut alice = Member::new(config(&planes), "alice").await;
    let mut bob = Member::new(config(&planes), "bob").await;
    let group = alice.client.create_group("Rope", GroupKind::Classic).unwrap();
    join(&mut alice, &mut bob, group, "Bob").await;
    let id = bob.client.send_attachment(group, file(), data(1), None).unwrap();
    assert!(bob.client.transfer_step().await.unwrap());
    for name in ["carol", "dave"] {
        let mut more = Member::new(config(&planes), name).await;
        join(&mut alice, &mut more, group, name).await;
    }
    hears(&mut bob, group, |v| v.devices == 4).await;
    bob.until("bob is told", |c| matches!(c.attachment_state(id).unwrap().full, MediaState::Failed { failure: MediaFailure::NotSent })).await;
    let next = bob.client.send_attachment(group, file(), data(2), None).unwrap();
    bob.until("the next file", |c| sent(c, group, next)).await;
    alice.until("alice has the next", |c| record(c, group, next).is_some()).await;
    assert!(record(&alice.client, group, id).is_none());
    assert_eq!(alice.read(next).await, data(2));
    planes.cleanup().await;
}

/// The history is cleared and an upload cancelled while the network is
/// down: once it is back, after a restart, every object goes, a few at a
/// time so that the client does not stand still.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_object_of_an_upload_dropped_offline_stays_on_the_server() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let mut through_relay = config(&planes);
    through_relay.poste_rpc_url = relay.url.clone();
    let mut alice = Member::new(config(&planes), "alice").await;
    let mut bob = Member::new(through_relay.clone(), "bob").await;
    let mut groups = Vec::new();
    for title in ["Rope", "Anvil"] {
        let group = alice.client.create_group(title, GroupKind::Classic).unwrap();
        join(&mut alice, &mut bob, group, "Bob").await;
        groups.push(group);
    }
    let mut db = planes.poste_db().await;
    let stored = "SELECT count(*) FROM objects";
    let before: i64 = sqlx::query_scalar(stored).fetch_one(&mut db).await.unwrap();
    let big: Vec<u8> = (0..10).flat_map(data).collect();
    for group in &groups {
        let id = bob.client.send_attachment(*group, file(), big.clone(), None).unwrap();
        for _ in 0..20 {
            assert!(bob.client.transfer_step().await.unwrap());
        }
        relay.cut_after_puts(1);
        while bob.client.transfer_step().await.is_ok() {}
        if group == &groups[0] {
            bob.client.clear_history(*group).unwrap();
        } else {
            bob.client.cancel_attachment(id).unwrap();
        }
        bob.client.maintenance().await.ok();
        if group == &groups[1] {
            bob.reload_offline(through_relay.clone());
        }
        relay.restore();
    }
    bob.feed = bob.client.connect_feed().await.unwrap();
    let left: i64 = sqlx::query_scalar(stored).fetch_one(&mut db).await.unwrap();
    assert!(left - before >= 20, "there was something to delete: {left} {before}");
    let deletes = |relay: &ObjectRelay| relay.seen().iter().filter(|s| s.op == op::OBJECT_DELETE).count();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let asked = deletes(&relay);
        bob.client.maintenance().await.unwrap();
        assert!(deletes(&relay) - asked <= 16, "a few per call");
        let left: i64 = sqlx::query_scalar(stored).fetch_one(&mut db).await.unwrap();
        if left <= before {
            break;
        }
        assert!(Instant::now() < deadline, "objects left on the server: {left} > {before}");
    }
    planes.cleanup().await;
}

/// The files of the others in a chat, oldest first.
fn others(client: &Client, group: ConversationId) -> Vec<MessageId> {
    let page = client.message_page(group, None, 200).unwrap_or_default();
    page.into_iter().filter(|m| !m.from_me() && matches!(m.content, StoredContent::Attachment { .. })).map(|m| m.id).collect()
}

/// Mallory's modified client gives a file the id of Alice's, in another
/// chat they share with Bob, then deletes it for everyone. Bob keeps both
/// apart: each opens with its own bytes, and Alice's stays.
async fn an_id_reused_in_another_chat(alice_and_bob_alone: bool) {
    let planes = planes().await;
    let mut alice = Member::new(config(&planes), "alice").await;
    let mut bob = Member::new(config(&planes), "bob").await;
    let mut mallory = Member::new(config(&planes), "mallory").await;
    let (at_alice, at_bob) = if alice_and_bob_alone {
        let link = alice.client.create_invite().await.unwrap();
        let with_alice = bob.client.accept_invite(&link).await.unwrap();
        alice.until("bob is a contact", |c| !c.contacts().is_empty()).await;
        let with_bob = alice.client.contacts()[0].id.clone();
        (ConversationId::from_text(&with_bob).unwrap(), ConversationId::from_text(&with_alice).unwrap())
    } else {
        let group = alice.client.create_group("Rope", GroupKind::Classic).unwrap();
        join(&mut alice, &mut bob, group, "Bob").await;
        (group, group)
    };
    let shared = mallory.client.create_group("Anvil", GroupKind::Classic).unwrap();
    join(&mut mallory, &mut alice, shared, "Alice").await;
    join(&mut mallory, &mut bob, shared, "Bob").await;
    sees(&mut alice, "alice sees bob", shared, |v| v.devices == 3).await;

    let same = SentId::from_bytes([0x5a; 16]);
    alice.client.send_next_under(same);
    let hers = alice.client.send_attachment(at_alice, file(), data(1), None).unwrap();
    alice.until("alice's file", |c| sent(c, at_alice, hers)).await;
    bob.until("bob has alice's file", |c| !others(c, at_bob).is_empty()).await;
    let first = others(&bob.client, at_bob)[0];
    assert_eq!(bob.read(first).await, data(1));

    mallory.client.send_next_under(same);
    let theirs = mallory.client.send_attachment(shared, file(), data(2), None).unwrap();
    mallory.until("mallory's file", |c| sent(c, shared, theirs)).await;
    for m in [&mut alice, &mut bob] {
        m.until("mallory's file is here", |c| !others(c, shared).is_empty()).await;
    }
    let second = others(&bob.client, shared)[0];
    assert_eq!(bob.read(second).await, data(2), "mallory's own bytes");
    assert_eq!(bob.read(first).await, data(1), "alice's file was not replaced");

    mallory.client.delete_for_everyone(shared, &[theirs]).await.unwrap();
    for m in [&mut alice, &mut bob] {
        m.until("the deletion", |c| others(c, shared).is_empty()).await;
        m.client.maintenance().await.unwrap();
    }
    assert_eq!(bob.read(first).await, data(1), "alice's file was not deleted");
    let MediaState::Ready { media, pieces, .. } = alice.full(hers) else { panic!("{:?}", alice.full(hers)) };
    assert_eq!(alice.open(media, pieces), data(1), "nor her own copy");
    // Nor what the server keeps: Bob can fetch it again.
    bob.client.wipe_media_cache();
    bob.store();
    assert_eq!(bob.read(first).await, data(1), "nor its objects");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_id_reused_in_a_group_touches_no_file_of_a_private_chat() {
    an_id_reused_in_another_chat(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_id_reused_in_a_group_touches_no_file_of_another_group() {
    an_id_reused_in_another_chat(false).await;
}

/// The same between two members of one group: both files are shown, each
/// with its bytes. Then Alice removes hers for herself; Mallory reuses its
/// id and deletes that one: Alice's stays for the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_id_reused_by_another_member_touches_no_file_of_the_first() {
    let planes = planes().await;
    let mut alice = Member::new(config(&planes), "alice").await;
    let mut bob = Member::new(config(&planes), "bob").await;
    let mut mallory = Member::new(config(&planes), "mallory").await;
    let group = alice.client.create_group("Rope", GroupKind::Classic).unwrap();
    join(&mut alice, &mut bob, group, "Bob").await;
    join(&mut alice, &mut mallory, group, "Mallory").await;
    sees(&mut bob, "bob sees mallory", group, |v| v.devices == 3).await;
    for (seed, removed) in [(1, false), (3, true)] {
        let known = others(&bob.client, group);
        let new = |c: &Client| others(c, group).into_iter().filter(|id| !known.contains(id)).collect::<Vec<_>>();
        let same = SentId::from_bytes([seed; 16]);
        alice.client.send_next_under(same);
        let hers = alice.client.send_attachment(group, file(), data(seed), None).unwrap();
        alice.until("alice's file", |c| sent(c, group, hers)).await;
        bob.until("bob has alice's file", |c| new(c).len() == 1).await;
        let first = new(&bob.client)[0];
        if removed {
            assert_eq!(alice.client.delete_local(group, &[hers]).unwrap(), 1);
        }
        let here = others(&alice.client, group).len();
        mallory.client.send_next_under(same);
        let theirs = mallory.client.send_attachment(group, file(), data(seed + 1), None).unwrap();
        mallory.until("mallory's file", |c| sent(c, group, theirs)).await;
        reads_past(&mut mallory, &mut bob, group, &format!("bob {seed}")).await;
        reads_past(&mut mallory, &mut alice, group, &format!("alice {seed}")).await;
        assert_eq!(others(&alice.client, group).len(), here + 1, "alice has mallory's");
        let both = new(&bob.client);
        assert_eq!(both.len(), 2, "bob has both files");
        let second = both.into_iter().find(|id| *id != first).unwrap();
        if !removed {
            assert_eq!(bob.read(first).await, data(seed));
        }
        assert_eq!(bob.read(second).await, data(seed + 1));

        mallory.client.delete_for_everyone(group, &[theirs]).await.unwrap();
        reads_past(&mut mallory, &mut bob, group, &format!("bob deleted {seed}")).await;
        reads_past(&mut mallory, &mut alice, group, &format!("alice deleted {seed}")).await;
        alice.client.maintenance().await.unwrap();
        assert!(!others(&bob.client, group).contains(&second));
        // From the cache, or from the server in the second round.
        assert_eq!(bob.read(first).await, data(seed), "alice's file stays");
    }
    planes.cleanup().await;
}

/// Deleted by its author or by a moderator, a file leaves every device and
/// the server; the group's timer counts from the moment it left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_or_expired_file_leaves_the_devices_and_the_server() {
    let planes = planes().await;
    let mut alice = Member::new(config(&planes), "alice").await;
    let mut bob = Member::new(config(&planes), "bob").await;
    let group = alice.client.create_group("Rope", GroupKind::Classic).unwrap();
    join(&mut alice, &mut bob, group, "Bob").await;
    let mut db = planes.poste_db().await;
    let stored = "SELECT count(*) FROM objects";
    // The join's own objects go with their last read or stay: count from here.
    let before: i64 = sqlx::query_scalar(stored).fetch_one(&mut db).await.unwrap();

    for by_moderator in [false, true] {
        let id = bob.client.send_attachment(group, file(), data(1), None).unwrap();
        bob.until("bob's file", |c| sent(c, group, id)).await;
        alice.until("alice has it", |c| record(c, group, id).is_some()).await;
        assert_eq!(alice.read(id).await, data(1));
        assert!(!alice.vault.is_empty());
        if by_moderator {
            alice.client.moderator_delete(group, vec![id]).await.unwrap();
        } else {
            bob.client.delete_for_everyone(group, &[id]).await.unwrap();
        }
        let gone = |c: &Client| record(c, group, id).is_none_or(|m| m.content == StoredContent::Deleted);
        for m in [&mut alice, &mut bob] {
            m.until("the deletion", gone).await;
            m.client.maintenance().await.unwrap();
            m.store();
            assert!(m.vault.is_empty(), "no copy kept (by a moderator: {by_moderator})");
        }
        let after: i64 = sqlx::query_scalar(stored).fetch_one(&mut db).await.unwrap();
        assert!(after <= before, "objects left on the server: {after} > {before} (by a moderator: {by_moderator})");
    }

    alice.client.set_group_timer(group, ExpiryTimer::Day1).await.unwrap();
    for m in [&mut alice, &mut bob] {
        sees(m, "the timer", group, |v| v.timer == ExpiryTimer::Day1).await;
    }
    let id = bob.client.send_attachment(group, file(), data(2), None).unwrap();
    assert_eq!(record(&bob.client, group, id).unwrap().expires_at_ms, None, "not before it left");
    bob.until("the timed file", |c| sent(c, group, id)).await;
    alice.until("alice has the timed file", |c| record(c, group, id).is_some()).await;
    let (ours, theirs) = (record(&bob.client, group, id).unwrap().expires_at_ms, record(&alice.client, group, id).unwrap().expires_at_ms);
    let day = 24 * 3_600_000;
    assert!(ours.is_some_and(|t| t > qxp_planes::now_ms() + day - 120_000), "{ours:?}");
    assert!(theirs.is_some_and(|t| t.abs_diff(ours.unwrap()) < 60_000), "{theirs:?} {ours:?}");
    planes.cleanup().await;
}

/// A photo with its preview reaches every member, each from its own copy;
/// the preview comes alone and the photo waits for a tap on mobile data.
/// It is in the shared media, and forwarded to another group it is another
/// file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_photo_reaches_every_member_and_is_forwarded_as_another_file() {
    let planes = planes().await;
    let mut alice = Member::new(config(&planes), "alice").await;
    let mut bob = Member::new(config(&planes), "bob").await;
    let mut carol = Member::new(config(&planes), "carol").await;
    let group = alice.client.create_group("Rope", GroupKind::Classic).unwrap();
    join(&mut alice, &mut bob, group, "Bob").await;
    join(&mut alice, &mut carol, group, "Carol").await;
    let image = OutgoingAttachment { kind: FileKind::Image, mime: "image/jpeg".into(), name: None, waveform: None };
    let id = alice.client.send_attachment(group, image, photo(), Some(preview())).unwrap();
    assert!(matches!(alice.full(id), MediaState::Uploading { .. }));
    alice.until("the photo leaves", |c| sent(c, group, id)).await;

    let mut copies = Vec::new();
    for m in [&mut bob, &mut carol] {
        m.until("the preview", |c| record(c, group, id).is_some() && matches!(c.attachment_state(id).unwrap().thumbnail, Some(MediaState::Ready { .. }))).await;
        assert_eq!(m.full(id), MediaState::Remote, "no photo before a tap on mobile data");
        assert_eq!(m.read(id).await, photo());
        let StoredContent::Attachment { full, .. } = record(&m.client, group, id).unwrap().content else { panic!() };
        copies.push(full);
        let shared = m.client.shared_media(&SharedMediaQuery { conversation: group, kind: SharedMediaKind::Media, before: None, limit: 10 }).unwrap();
        assert_eq!(shared.items.iter().map(|i| i.message.id).collect::<Vec<_>>(), [id]);
    }
    assert_eq!(copies[0].manifest, copies[1].manifest);
    assert_ne!(copies[0].replica, copies[1].replica, "two readers, two copies");

    // Bob forwards it to a group of his own with Alice.
    let other = bob.client.create_group("Anvil", GroupKind::Classic).unwrap();
    join(&mut bob, &mut alice, other, "Alice").await;
    let source = ForwardSource { message: id, data: Some(photo()), thumbnail: Some(preview()) };
    let made = bob.client.forward_message(source, &[other]).await.unwrap()[0].message;
    bob.until("the forward leaves", |c| sent(c, other, made)).await;
    alice.until("alice has the forward", |c| record(c, other, made).is_some()).await;
    let got = record(&alice.client, other, made).unwrap();
    assert!(got.extras.flags.forwarded && !got.from_me());
    let StoredContent::Attachment { full, .. } = &got.content else { panic!() };
    assert_ne!(full.manifest, copies[0].manifest);
    assert_eq!(alice.read(made).await, photo());

    // A locked group refuses the forward before anything is sent.
    alice.client.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    sees(&mut alice, "locked", group, |v| v.locked).await;
    sees(&mut bob, "locked", group, |v| v.locked).await;
    let source = ForwardSource { message: id, data: Some(photo()), thumbnail: None };
    let held = bob.client.stalled_uploads().len();
    assert_eq!(bob.client.forward_message(source, &[other, group]).await.unwrap_err(), CoreError::Conflict("the chat is locked"));
    assert_eq!(bob.client.stalled_uploads().len(), held);
    assert!(!bob.client.transfer_step().await.unwrap());
    planes.cleanup().await;
}

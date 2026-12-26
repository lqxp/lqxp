//! Reading the default public channel with the real client core against
//! the real Poste: moderators post through `CHANNEL_APPEND`, every account
//! reads the channel over its own anonymous reader connection, live while
//! open and by catching up when opened again, with the verified state kept
//! across restarts. A hostile Poste (a relay holding the Poste and witness
//! keys) that withholds, reorders or forks the log is caught by readers
//! (PostgreSQL required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine as _;
use common::hostile::{ChannelRelay, ForgedCosignatures};
use common::{NativePlatform, Options, Planes};
use qxp_core::channel::{
    leaf_of_envelope, ChannelCheckpoint, ChannelCheckpointSigner, ChannelCosignature, ChannelId, ChannelText, DisplayName,
    EntryBody, Genesis, ModeratorCert, ModeratorId, ModeratorRevoke, Post, Retract, RevokeReason, SignedEntry, LEAF_MAX_LEN,
};
use qxp_core::client::channel::{ChannelConn, MAX_SHORT_CONNECTIONS, SHORT_CONNECTION_WINDOW_MS};
use qxp_core::client::feedconn::{FeedStatus, FeedWake};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::{Client, ClientConfig, Platform};
use qxp_core::merkle::ProofTree;
use qxp_core::model::{Alarm, ChannelHealth, ChannelRemoval, ClientEvent};
use qxp_core::noise::StaticPublic;
use qxp_core::sig::{IdentityKey, MlDsa44Key, MlDsa65Key};
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_wire::body::{ChannelAppendAck, ErrorCode, Item};
use qxp_wire::{decode_message, op, Direction, Plane};

const PG: &str = "QXP_TEST_POSTGRES_URL";
const WAIT: Duration = Duration::from_secs(20);
/// Plan C3: a post reaches an open reader within 10 s.
const LIVE_BOUND: Duration = Duration::from_secs(10);
const FEED_ID: u32 = 2;

struct Channel {
    planes: Planes,
    root: IdentityKey,
    id: ChannelId,
    alice: MlDsa44Key,
    alice_seq: u64,
}

fn today() -> u32 {
    qxp_planes::today()
}

impl Channel {
    /// The planes with a channel holding its genesis and Alice's
    /// certificate (5 leaves).
    async fn start() -> Self {
        assert!(std::env::var(PG).is_ok(), "{PG} must be set");
        let root = IdentityKey::generate().unwrap();
        let planes = Planes::start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
        let id = ChannelId::of_root(&root.public());
        let ch = Self { planes, root, id, alice: MlDsa44Key::generate().unwrap(), alice_seq: 0 };
        let genesis = ch.root_entry(EntryBody::Genesis(Genesis {
            created_day: today(),
            name: DisplayName::new("QxChat announcements".into()).unwrap(),
            description: ChannelText::new("News from the QxChat team.".into()).unwrap(),
            listed: false,
        }));
        ch.append(&genesis).await.unwrap();
        let cert = ch.cert(&ch.alice, "Alice");
        ch.append(&cert).await.unwrap();
        ch
    }

    fn root_entry(&self, body: EntryBody) -> SignedEntry {
        SignedEntry::sign_root(body, &self.root).unwrap()
    }

    fn cert(&self, key: &MlDsa44Key, name: &str) -> SignedEntry {
        self.root_entry(EntryBody::ModeratorCert(Box::new(ModeratorCert {
            public: key.public(),
            serial: 1,
            not_before_day: today() - 1,
            not_after_day: today() + 30,
            display_name: DisplayName::new(name.into()).unwrap(),
        })))
    }

    fn post_by(&self, key: &MlDsa44Key, seq: u64, text: &str) -> SignedEntry {
        let post = Post { moderator: ModeratorId(key.key_id()), seq, day: today(), reply_to: None, text: ChannelText::new(text.into()).unwrap() };
        SignedEntry::sign_moderator(EntryBody::Post(post), &self.id, key).unwrap()
    }

    /// Alice posts `text`; returns its leaf index.
    async fn alice_posts(&mut self, text: &str) -> u64 {
        self.alice_seq += 1;
        let entry = self.post_by(&self.alice, self.alice_seq, text);
        self.append(&entry).await.unwrap().first_index
    }

    async fn append(&self, entry: &SignedEntry) -> Result<ChannelAppendAck, CoreError> {
        let key = StaticPublic::from_bytes(&B64.decode(&self.planes.pinned.poste_static).unwrap()).unwrap();
        let url = format!("{}/v2/poste/rpc", self.planes.ws_base);
        let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), &url, Plane::Poste, &key).await.unwrap();
        let outcome = rpc.call(op::CHANNEL_APPEND, &entry.encode()).await;
        rpc.close().await;
        Ok(ChannelAppendAck::decode(&outcome?.body).unwrap())
    }

    async fn reader(&self, config: ClientConfig, login: &str) -> Client {
        let mut c = Client::new(config, NativePlatform::boxed(), None).unwrap();
        c.register(login, "a long enough password", login).await.unwrap();
        c
    }
}

fn texts(c: &Client) -> Vec<String> {
    c.channel_posts(None, 200).unwrap().posts.iter().map(|p| p.text.clone()).collect()
}

fn alarms(c: &mut Client) -> Vec<Alarm> {
    c.take_events()
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::Alarm { alarm, .. } => Some(alarm),
            _ => None,
        })
        .collect()
}

/// Reads the channel until `done`, opening a reader connection when there
/// is none and opening a new one when the core asks. Returns the number of
/// connections opened.
async fn read_until(c: &mut Client, conn: &mut Option<ChannelConn>, done: impl Fn(&Client) -> bool) -> u32 {
    let deadline = Instant::now() + WAIT;
    let mut opened = 0;
    while !done(c) {
        assert!(Instant::now() < deadline, "channel not read in time: {:?} {:?}", c.channel_status().unwrap(), c.diagnostics().channel);
        let mut open = match conn.take() {
            Some(open) => open,
            None => {
                opened += 1;
                c.open_channel().await.unwrap()
            }
        };
        match c.sync_channel(&mut open, 100).await.unwrap() {
            FeedStatus::Continue => *conn = Some(open),
            FeedStatus::Reconnect => c.close_channel(open).await,
        }
    }
    opened
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readers_follow_posts_live_and_catch_up_after_reopening() {
    let mut ch = Channel::start().await;
    let config = ch.planes.client_config();
    let mut readers = Vec::new();
    for login in ["reader1", "reader2"] {
        readers.push(ch.reader(config.clone(), login).await);
    }
    // Every account has the channel before reading it.
    let status = readers[0].channel_status().unwrap();
    assert_eq!(status.channel, B64URL.encode(ch.id.0));
    assert_eq!((status.name, status.tree_size, status.posts, status.open), (None, 0, 0, false));

    let mut conns: Vec<Option<ChannelConn>> = vec![None, None];
    for (r, conn) in readers.iter_mut().zip(conns.iter_mut()) {
        let tokens = r.token_count(Context::Subscribe);
        read_until(r, conn, |c| c.channel_status().unwrap().tree_size == 5).await;
        // One unlinkable subscription token per reader connection, nothing else.
        assert_eq!(r.token_count(Context::Subscribe), tokens - 1);
        let status = r.channel_status().unwrap();
        assert_eq!(status.name.as_deref(), Some("QxChat announcements"));
        assert_eq!(status.description.as_deref(), Some("News from the QxChat team."));
        assert!(status.open);
        assert_eq!(conn.as_ref().unwrap().start, 0);
    }

    let posted = Instant::now();
    let first = ch.alice_posts("First post").await;
    for (r, conn) in readers.iter_mut().zip(conns.iter_mut()) {
        assert_eq!(read_until(r, conn, |c| texts(c) == ["First post"]).await, 0, "pushed on the open connection");
        assert!(r.take_events().contains(&ClientEvent::ChannelUpdated));
        let post = &r.channel_posts(None, 10).unwrap().posts[0];
        assert_eq!((post.index, post.author.as_str(), post.removed), (first, "Alice", None));
        assert_eq!(post.moderator, B64URL.encode(ch.alice.key_id()));
    }
    assert!(posted.elapsed() < LIVE_BOUND, "live in {:?}", posted.elapsed());

    // Reader 2 closes the channel: nothing reaches it; reader 1 still
    // gets posts live.
    let closed = conns[1].take().unwrap();
    readers[1].close_channel(closed).await;
    assert!(!readers[1].channel_status().unwrap().open);
    ch.alice_posts("While closed").await;
    read_until(&mut readers[0], &mut conns[0], |c| texts(c).len() == 2).await;
    assert_eq!(texts(&readers[1]), ["First post"]);

    // Restarted from its saved state, reader 2 keeps what it verified and
    // catches up from there when it opens the channel.
    let size = readers[1].channel_status().unwrap().tree_size;
    let saved = readers[1].export_state().unwrap();
    let mut restarted = Client::new(config.clone(), NativePlatform::boxed(), Some(&saved)).unwrap();
    assert_eq!(texts(&restarted), ["First post"]);
    assert_eq!(restarted.channel_status().unwrap().tree_size, size);
    let mut conn = Some(restarted.open_channel().await.unwrap());
    assert_eq!(conn.as_ref().unwrap().start, size, "catch-up starts after the verified leaves");
    read_until(&mut restarted, &mut conn, |c| texts(c) == ["First post", "While closed"]).await;

    // Pages, newest last.
    let page = restarted.channel_posts(None, 1).unwrap();
    assert_eq!(page.posts.iter().map(|p| p.text.as_str()).collect::<Vec<_>>(), ["While closed"]);
    let older = restarted.channel_posts(page.before, 1).unwrap();
    assert_eq!((older.posts[0].text.as_str(), older.before), ("First post", None));

    // A moderator removes its own post.
    ch.alice_seq += 1;
    let retract = Retract { moderator: ModeratorId(ch.alice.key_id()), seq: ch.alice_seq, target: first };
    ch.append(&SignedEntry::sign_moderator(EntryBody::Retract(retract), &ch.id, &ch.alice).unwrap()).await.unwrap();
    read_until(&mut restarted, &mut conn, |c| c.channel_posts(None, 10).unwrap().posts[0].removed.is_some()).await;
    let removed = &restarted.channel_posts(None, 10).unwrap().posts[0];
    assert_eq!((removed.removed, removed.text.as_str()), (Some(ChannelRemoval::Moderator), ""));

    for r in readers.iter_mut().chain([&mut restarted]) {
        let counts = r.diagnostics().channel;
        assert_eq!((counts.refused_updates, counts.rejected_entries, counts.split_views), (0, 0, 0), "{counts:?}");
        assert!(alarms(r).is_empty());
    }
    ch.planes.cleanup().await;
}

/// The web worker reads the channel inside the feed's wait: a post wakes
/// that wait at once, with no polling of either socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_feed_wait_reads_the_channel_too() {
    let mut ch = Channel::start().await;
    let mut r = ch.reader(ch.planes.client_config(), "reader1").await;
    let mut feed = r.connect_feed().await.unwrap();
    let mut conn = Some(r.open_channel().await.unwrap());
    read_until(&mut r, &mut conn, |c| c.channel_status().unwrap().tree_size == 5).await;
    let mut open = conn.take().unwrap();
    let posted = Instant::now();
    ch.alice_posts("Seen in the feed wait").await;
    // A grid far away: only the channel post can end this wait early.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let far = (now, 3_600_000);
    loop {
        assert!(posted.elapsed() < LIVE_BOUND, "post not read in the feed wait");
        let woke = r.wait_feed_and_channel(&mut feed, 100, far, futures::future::pending(), Some(&mut open)).await.unwrap();
        assert!(matches!(woke, FeedWake::Quiet | FeedWake::Maintenance), "{woke:?}");
        if texts(&r) == ["Seen in the feed wait"] {
            break;
        }
    }
    assert!(r.take_events().contains(&ClientEvent::ChannelUpdated));
    // A request still cuts the wait short with the channel open.
    let woke = r.wait_feed_and_channel(&mut feed, 100, far, futures::future::ready(()), Some(&mut open)).await.unwrap();
    assert_eq!(woke, FeedWake::Woken);
    r.close_channel(open).await;
    ch.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_moderator_is_refused_and_its_cut_off_posts_withdrawn() {
    let mut ch = Channel::start().await;
    let bob = MlDsa44Key::generate().unwrap();
    ch.append(&ch.cert(&bob, "Bob")).await.unwrap();
    ch.append(&ch.post_by(&bob, 1, "From Bob")).await.unwrap();
    ch.alice_posts("From Alice").await;
    let mut reader = ch.reader(ch.planes.client_config(), "reader").await;
    let mut conn = None;
    read_until(&mut reader, &mut conn, |c| texts(c).len() == 2).await;

    // Bob's key leaked: the owner revokes it with a cut-off before his post.
    let revoke = ModeratorRevoke { moderator: ModeratorId(bob.key_id()), last_valid_seq: 0, reason: RevokeReason::Compromised };
    ch.append(&ch.root_entry(EntryBody::ModeratorRevoke(revoke))).await.unwrap();
    read_until(&mut reader, &mut conn, |c| texts(c) == ["From Alice"]).await;
    assert_eq!(reader.diagnostics().channel.withdrawn, 1);

    let refused = ch.append(&ch.post_by(&bob, 2, "Still Bob")).await.unwrap_err();
    assert_eq!(refused, CoreError::Remote(ErrorCode::Unauthorized as u16));
    ch.alice_posts("Later").await;
    read_until(&mut reader, &mut conn, |c| texts(c).len() == 2).await;
    assert_eq!(texts(&reader), ["From Alice", "Later"]);
    assert!(alarms(&mut reader).is_empty());
    ch.planes.cleanup().await;
}

/// An attack on revocations, refused: the operator never appends the owner's
/// revocation of a leaked key. The Poste signs and has its head cosigned
/// again every quarter of an hour, so a reader can refuse a head cosigned
/// more than an hour ago and show the channel as stale; the owner's client
/// raises `channel-revocation-withheld` when its revocation is still
/// missing after that hour. Clocks an hour and a minute ahead stand for
/// the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withheld_revocation_shows_as_stale_and_alarms_the_owner() {
    const LATER_MS: i64 = qxp_core::channel::CHANNEL_FRESH_MS as i64 + 60_000;
    let ch = Channel::start().await;
    let bob = MlDsa44Key::generate().unwrap();
    ch.append(&ch.cert(&bob, "Bob")).await.unwrap();
    ch.append(&ch.post_by(&bob, 1, "From Bob")).await.unwrap();
    let config = ch.planes.client_config();
    let mut owner = ch.reader(config.clone(), "owner").await;
    let mut conn = None;
    read_until(&mut owner, &mut conn, |c| texts(c) == ["From Bob"]).await;
    assert_eq!(owner.channel_status().unwrap().health, ChannelHealth::Ok);

    // The heartbeat moves the head forward in time with no new leaf.
    let before = owner.channel_status().unwrap().head_time_ms.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    ch.planes.poste.channel.as_ref().unwrap().heartbeat().await.unwrap();
    read_until(&mut owner, &mut conn, |c| c.channel_status().unwrap().head_time_ms > Some(before)).await;
    assert_eq!(owner.diagnostics().channel.refused_updates, 0);

    // Bob's key leaks; the owner hands the revocation over, the operator
    // drops it.
    let issued = qxp_planes::now_ms();
    owner.channel_expect_revocation(bob.key_id(), issued).unwrap();
    owner.check_revocations();
    assert!(alarms(&mut owner).is_empty(), "not yet");

    // An hour later: no fresh head came, the channel is stale and the
    // owner's revocation is missing.
    let saved = owner.export_state().unwrap();
    let mut late = Client::new(config.clone(), NativePlatform::skewed(LATER_MS), Some(&saved)).unwrap();
    assert_eq!(late.channel_status().unwrap().health, ChannelHealth::Stale);
    late.check_revocations();
    late.check_revocations();
    assert_eq!(alarms(&mut late), [Alarm::ChannelRevocationWithheld], "raised once");
    // A head the witnesses cosigned now counts as an hour old for this
    // clock, and so does every log head: the reader takes no token, opens
    // no connection, and says why (the channel verifier's own refusal of
    // a stale head is `tests/channel.rs` in qxp-core). Nothing shown
    // changes.
    ch.planes.poste.channel.as_ref().unwrap().heartbeat().await.unwrap();
    for _ in 0..2 {
        assert_eq!(late.open_channel().await.err(), Some(qxp_core::CoreError::UntrustedKey));
    }
    assert_eq!(alarms(&mut late), [Alarm::TransparencyLogStale], "raised once");
    assert!(late.diagnostics().stale_log_heads >= 2, "{:?}", late.diagnostics());
    assert_eq!(texts(&late), ["From Bob"]);

    // Once the revocation is in the log, the owner stops waiting for it.
    let revoke = ModeratorRevoke { moderator: ModeratorId(bob.key_id()), last_valid_seq: 0, reason: RevokeReason::Compromised };
    ch.append(&ch.root_entry(EntryBody::ModeratorRevoke(revoke))).await.unwrap();
    read_until(&mut owner, &mut conn, |c| texts(c).is_empty()).await;
    let saved = owner.export_state().unwrap();
    let mut late = Client::new(config, NativePlatform::skewed(LATER_MS), Some(&saved)).unwrap();
    late.check_revocations();
    assert!(alarms(&mut late).is_empty());
    assert!(alarms(&mut owner).is_empty());
    ch.planes.cleanup().await;
}

/// What the hostile relay does to the reader connections through it.
struct Tamper {
    channel: ChannelId,
    signer: ChannelCheckpointSigner,
    witness: MlDsa65Key,
    forged: ForgedCosignatures,
    /// Drop the `ITEM` of this index, this many more times.
    withhold: Mutex<Option<(u64, u32)>>,
    /// Swap the leaves of this index and the next.
    swap: Mutex<Option<(u64, Option<Vec<u8>>)>>,
    /// Sign every head again over the leaves as relayed.
    resign: AtomicBool,
    /// Sign the next head again over another root.
    fork_next: AtomicBool,
    /// Replace every head with bytes that do not parse.
    garble_heads: AtomicBool,
    /// Sign the next head again one leaf short, inside the last entry.
    cut_next: AtomicBool,
    relayed: Mutex<BTreeMap<u64, Vec<u8>>>,
}

fn item(channel: &ChannelId, seq: u64, envelope: &[u8]) -> Vec<u8> {
    qxp_planes::poste::feed::item_message(seq, &channel.0, envelope).unwrap()
}

impl Tamper {
    fn new(ch: &Channel) -> Arc<Self> {
        let keys = qxp_planes::keys::PosteKeys::load(&ch.planes.key_dir, false).unwrap();
        Arc::new(Self {
            channel: ch.id,
            signer: keys.channel,
            witness: qxp_planes::witness::local_key(&ch.planes.key_dir).unwrap(),
            forged: ForgedCosignatures::default(),
            withhold: Mutex::new(None),
            swap: Mutex::new(None),
            resign: AtomicBool::new(false),
            fork_next: AtomicBool::new(false),
            garble_heads: AtomicBool::new(false),
            cut_next: AtomicBool::new(false),
            relayed: Mutex::new(BTreeMap::new()),
        })
    }

    fn rewrite(&self, msg: &[u8]) -> Vec<Vec<u8>> {
        let parsed = decode_message(msg, Direction::ServerToClient).unwrap();
        let record = parsed.first().unwrap();
        match record.op {
            op::CHECKPOINT if self.garble_heads.load(Ordering::SeqCst) => vec![vec![0xff; 16]],
            op::ITEM => {
                let it = Item::decode(record.body).unwrap();
                let (seq, envelope) = (it.seq, it.envelope.to_vec());
                if let Some((index, left)) = self.withhold.lock().unwrap().as_mut() {
                    if *index == seq && *left > 0 {
                        *left -= 1;
                        return Vec::new();
                    }
                }
                let out = {
                    let mut swap = self.swap.lock().unwrap();
                    match swap.take() {
                        Some((at, None)) if at == seq => {
                            *swap = Some((at, Some(envelope)));
                            return Vec::new();
                        }
                        Some((at, Some(held))) if at + 1 == seq => vec![(at, envelope), (seq, held)],
                        other => {
                            *swap = other;
                            vec![(seq, envelope)]
                        }
                    }
                };
                let mut relayed = self.relayed.lock().unwrap();
                out.into_iter()
                    .map(|(seq, envelope)| {
                        let full: &[u8; LEAF_MAX_LEN] = envelope.as_slice().try_into().unwrap();
                        relayed.insert(seq, leaf_of_envelope(full).unwrap().to_vec());
                        item(&self.channel, seq, &envelope)
                    })
                    .collect()
            }
            op::CHECKPOINT if self.cut_next.swap(false, Ordering::SeqCst) => {
                let real = ChannelCheckpoint::from_wire(&self.channel, FEED_ID, record.body).unwrap();
                let size = real.tree_size - 1;
                let relayed = self.relayed.lock().unwrap();
                let mut tree = ProofTree::<Vec<u8>>::new();
                for i in 0..size {
                    tree.push(relayed[&i].clone()).unwrap();
                }
                let cut = self.signer.sign(&self.channel, size, tree.root(), real.time_ms).unwrap();
                let cosignature = ChannelCosignature::sign(&self.witness, &cut, qxp_planes::now_ms()).unwrap();
                self.forged.lock().unwrap().insert(size, vec![cosignature.encode()]);
                vec![qxp_planes::ws::reply(op::CHECKPOINT, 0, &cut.to_wire(FEED_ID).unwrap()).unwrap()]
            }
            op::CHECKPOINT if self.resign.load(Ordering::SeqCst) || self.fork_next.swap(false, Ordering::SeqCst) => {
                let real = ChannelCheckpoint::from_wire(&self.channel, FEED_ID, record.body).unwrap();
                let root = if self.resign.load(Ordering::SeqCst) {
                    let relayed = self.relayed.lock().unwrap();
                    let mut tree = ProofTree::<Vec<u8>>::new();
                    for i in 0..real.tree_size {
                        tree.push(relayed[&i].clone()).unwrap();
                    }
                    tree.root()
                } else {
                    let mut root = real.root;
                    root[0] ^= 1;
                    root
                };
                let forged = self.signer.sign(&self.channel, real.tree_size, root, real.time_ms).unwrap();
                let cosignature = ChannelCosignature::sign(&self.witness, &forged, qxp_planes::now_ms()).unwrap();
                self.forged.lock().unwrap().insert(real.tree_size, vec![cosignature.encode()]);
                vec![qxp_planes::ws::reply(op::CHECKPOINT, 0, &forged.to_wire(FEED_ID).unwrap()).unwrap()]
            }
            _ => vec![msg.to_vec()],
        }
    }
}

/// A reader whose channel connections and cosignatures go through a
/// hostile relay.
async fn hostile_reader(ch: &Channel, tamper: &Arc<Tamper>, login: &str) -> (Client, ChannelRelay, ClientConfig) {
    hostile_reader_on(ch, tamper, login, NativePlatform::boxed()).await
}

async fn hostile_reader_on(ch: &Channel, tamper: &Arc<Tamper>, login: &str, platform: Box<dyn Platform>) -> (Client, ChannelRelay, ClientConfig) {
    let mut config = ch.planes.client_config();
    let upstream_cosignatures = config.channel.as_ref().unwrap().cosignatures_url.clone();
    let t = tamper.clone();
    let relay = ChannelRelay::start(config.poste_feed_url.clone(), upstream_cosignatures, Arc::new(move |m: &[u8]| t.rewrite(m)), tamper.forged.clone()).await;
    config.poste_feed_url = relay.feed_url.clone();
    config.channel.as_mut().unwrap().cosignatures_url = relay.cosignatures_url.clone();
    let mut c = Client::new(config.clone(), platform, None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    (c, relay, config)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withheld_posts_are_fetched_again_then_raise_an_alarm() {
    let mut ch = Channel::start().await;
    ch.alice_posts("one").await;
    let second = ch.alice_posts("two").await;
    ch.alice_posts("three").await;
    let tamper = Tamper::new(&ch);
    let (mut reader, relay, _) = hostile_reader(&ch, &tamper, "reader").await;

    // Left out once: the reader asks again on a new connection and gets it.
    *tamper.withhold.lock().unwrap() = Some((second, 1));
    let mut conn = None;
    let opened = read_until(&mut reader, &mut conn, |c| texts(c).len() == 3).await;
    assert_eq!(opened, 2, "fetched again on a second connection");
    assert_eq!(texts(&reader), ["one", "two", "three"]);
    assert!(alarms(&mut reader).is_empty());

    // Left out every time: after the second miss, the alarm; nothing
    // after the gap is shown.
    let next = reader.channel_status().unwrap().tree_size;
    *tamper.withhold.lock().unwrap() = Some((next, u32::MAX));
    assert_eq!(ch.alice_posts("four").await, next);
    read_until(&mut reader, &mut conn, |c| c.channel_status().unwrap().health == ChannelHealth::Withheld).await;
    assert_eq!(alarms(&mut reader), [Alarm::ChannelWithheld]);
    ch.alice_posts("five").await;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let mut open = conn.take().unwrap();
        assert_eq!(reader.sync_channel(&mut open, 100).await.unwrap(), FeedStatus::Continue);
        conn = Some(open);
    }
    assert_eq!(texts(&reader), ["one", "two", "three"]);
    assert!(alarms(&mut reader).is_empty(), "raised once");

    // The relay stops: reopening fetches the missing posts.
    *tamper.withhold.lock().unwrap() = None;
    reader.close_channel(conn.take().unwrap()).await;
    read_until(&mut reader, &mut conn, |c| texts(c).len() == 5).await;
    assert_eq!(reader.channel_status().unwrap().health, ChannelHealth::Ok);
    assert!(relay.connections.load(Ordering::SeqCst) >= 4);
    ch.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reordered_posts_are_caught_signed_or_not() {
    let mut ch = Channel::start().await;
    let first = ch.alice_posts("one").await;
    ch.alice_posts("two").await;

    // Swapped under the real head: the leaves no longer hash to its root.
    let tamper = Tamper::new(&ch);
    *tamper.swap.lock().unwrap() = Some((first, None));
    let (mut reader, _relay, _) = hostile_reader(&ch, &tamper, "reader1").await;
    let mut conn = None;
    read_until(&mut reader, &mut conn, |c| c.channel_status().unwrap().health == ChannelHealth::SplitView).await;
    assert_eq!(alarms(&mut reader), [Alarm::ChannelSplitView]);
    assert!(texts(&reader).is_empty());
    assert!(matches!(reader.open_channel().await, Err(CoreError::State("channel split view not acknowledged"))));

    // Swapped and signed again with the Poste and witness keys: the
    // sequence numbers give it away.
    let tamper = Tamper::new(&ch);
    *tamper.swap.lock().unwrap() = Some((first, None));
    tamper.resign.store(true, Ordering::SeqCst);
    let (mut reader, _relay, _) = hostile_reader(&ch, &tamper, "reader2").await;
    let mut conn = None;
    read_until(&mut reader, &mut conn, |c| c.diagnostics().channel.rejected_entries > 0).await;
    assert_eq!(alarms(&mut reader), [Alarm::ChannelEntryRejected]);
    assert_eq!(texts(&reader), ["one"], "the post moved ahead of its predecessor is refused");
    ch.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forked_head_stops_the_channel_until_acknowledged() {
    let mut ch = Channel::start().await;
    ch.alice_posts("one").await;
    let tamper = Tamper::new(&ch);
    let (mut reader, _relay, config) = hostile_reader(&ch, &tamper, "reader").await;
    let mut conn = None;
    read_until(&mut reader, &mut conn, |c| texts(c) == ["one"]).await;
    reader.close_channel(conn.take().unwrap()).await;

    // On the next connection the Poste shows another tree of the same
    // size, signed and cosigned.
    tamper.fork_next.store(true, Ordering::SeqCst);
    read_until(&mut reader, &mut conn, |c| c.channel_status().unwrap().health == ChannelHealth::SplitView).await;
    assert_eq!(alarms(&mut reader), [Alarm::ChannelSplitView]);
    assert_eq!(reader.diagnostics().channel.split_views, 1);
    assert_eq!(texts(&reader), ["one"], "nothing changed");

    // The stop survives a restart, and refuses to read until acknowledged.
    let saved = reader.export_state().unwrap();
    let mut reader = Client::new(config, NativePlatform::boxed(), Some(&saved)).unwrap();
    assert_eq!(reader.channel_status().unwrap().health, ChannelHealth::SplitView);
    assert!(matches!(reader.open_channel().await, Err(CoreError::State(_))));
    reader.acknowledge_channel_split_view().unwrap();
    let status = reader.channel_status().unwrap();
    assert_eq!((status.health, status.tree_size, status.posts), (ChannelHealth::Ok, 0, 0), "read again from leaf 0");
    ch.alice_posts("two").await;
    let mut conn = None;
    read_until(&mut reader, &mut conn, |c| texts(c) == ["one", "two"]).await;
    ch.planes.cleanup().await;
}

/// Syncs the open connection for about `ms` (reconnecting when asked).
async fn sync_for(c: &mut Client, conn: &mut Option<ChannelConn>, ms: u64) {
    let deadline = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < deadline {
        let mut open = match conn.take() {
            Some(open) => open,
            None => c.open_channel().await.unwrap(),
        };
        match c.sync_channel(&mut open, 100).await.unwrap() {
            FeedStatus::Continue => *conn = Some(open),
            FeedStatus::Reconnect => c.close_channel(open).await,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_waits_for_late_cosignatures_and_shows_once_they_come() {
    let mut ch = Channel::start().await;
    ch.alice_posts("one").await;
    let tamper = Tamper::new(&ch);
    let (mut reader, relay, _) = hostile_reader(&ch, &tamper, "reader").await;
    let mut conn = None;
    read_until(&mut reader, &mut conn, |c| texts(c) == ["one"]).await;

    // The cosignature endpoint fails while the head of "two" arrives: the
    // post stays hidden, and nothing new is posted after it.
    relay.cosignatures_down.store(true, Ordering::SeqCst);
    ch.alice_posts("two").await;
    let deadline = Instant::now() + WAIT;
    while reader.diagnostics().channel.unwitnessed == 0 {
        assert!(Instant::now() < deadline, "head of the second post not received");
        sync_for(&mut reader, &mut conn, 100).await;
    }
    sync_for(&mut reader, &mut conn, 1_500).await;
    assert_eq!(texts(&reader), ["one"], "never shown before it is cosigned");
    assert_eq!(reader.channel_status().unwrap().health, ChannelHealth::AwaitingWitnesses);
    assert!(relay.cosignature_requests.load(Ordering::SeqCst) >= 3, "asked again");

    // The witness comes back: the reader asks again on its own and shows
    // the post on the same connection.
    relay.cosignatures_down.store(false, Ordering::SeqCst);
    let connections = relay.connections.load(Ordering::SeqCst);
    read_until(&mut reader, &mut conn, |c| texts(c) == ["one", "two"]).await;
    assert_eq!(relay.connections.load(Ordering::SeqCst), connections, "no new connection needed");
    assert_eq!(reader.channel_status().unwrap().health, ChannelHealth::Ok);
    assert!(alarms(&mut reader).is_empty());
    ch.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_never_cosigned_raises_an_alarm_after_bounded_asking() {
    let mut ch = Channel::start().await;
    ch.alice_posts("one").await;
    let tamper = Tamper::new(&ch);
    let ahead = Arc::new(AtomicU64::new(0));
    let (mut reader, relay, _) = hostile_reader_on(&ch, &tamper, "reader", NativePlatform::driven_clock(ahead.clone())).await;
    let mut conn = None;
    read_until(&mut reader, &mut conn, |c| texts(c) == ["one"]).await;

    relay.cosignatures_down.store(true, Ordering::SeqCst);
    let asked = relay.cosignature_requests.load(Ordering::SeqCst);
    ch.alice_posts("two").await;
    // Ten seconds of the reader's clock pass at every round.
    let deadline = Instant::now() + WAIT;
    while reader.channel_status().unwrap().health != ChannelHealth::NotWitnessed {
        assert!(Instant::now() < deadline, "not given up: {:?}", reader.diagnostics().channel);
        sync_for(&mut reader, &mut conn, 100).await;
        if reader.diagnostics().channel.unwitnessed > 0 {
            ahead.fetch_add(10_000, Ordering::SeqCst);
        }
    }
    let requests = relay.cosignature_requests.load(Ordering::SeqCst) - asked;
    assert!((2..=8).contains(&requests), "{requests} cosignature requests in two minutes");
    assert_eq!(alarms(&mut reader), [Alarm::ChannelNotWitnessed]);
    assert_eq!(reader.diagnostics().channel.witness_timeouts, 1);
    assert_eq!(texts(&reader), ["one"]);

    // Given up: no more asking, no second alarm.
    for _ in 0..10 {
        sync_for(&mut reader, &mut conn, 100).await;
        ahead.fetch_add(60_000, Ordering::SeqCst);
    }
    assert_eq!(relay.cosignature_requests.load(Ordering::SeqCst) - asked, requests);
    assert!(alarms(&mut reader).is_empty());
    assert_eq!(texts(&reader), ["one"]);

    // The witness is back and a new post comes: both posts show.
    relay.cosignatures_down.store(false, Ordering::SeqCst);
    ch.alice_posts("three").await;
    read_until(&mut reader, &mut conn, |c| texts(c) == ["one", "two", "three"]).await;
    assert_eq!(reader.channel_status().unwrap().health, ChannelHealth::Ok);
    ch.planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_poste_breaking_every_connection_cannot_drain_subscription_tokens() {
    let mut ch = Channel::start().await;
    ch.alice_posts("one").await;
    let tamper = Tamper::new(&ch);
    tamper.garble_heads.store(true, Ordering::SeqCst);
    let ahead = Arc::new(AtomicU64::new(0));
    let (mut reader, relay, _) = hostile_reader_on(&ch, &tamper, "reader", NativePlatform::driven_clock(ahead.clone())).await;
    let tokens = reader.token_count(Context::Subscribe);

    // Every connection ends on a head that does not parse.
    for _ in 0..MAX_SHORT_CONNECTIONS {
        let mut conn = reader.open_channel().await.unwrap();
        let deadline = Instant::now() + WAIT;
        while reader.sync_channel(&mut conn, 100).await.unwrap() == FeedStatus::Continue {
            assert!(Instant::now() < deadline, "head not received");
        }
        reader.close_channel(conn).await;
    }
    let connections = relay.connections.load(Ordering::SeqCst);
    assert_eq!(reader.token_count(Context::Subscribe), tokens - MAX_SHORT_CONNECTIONS);

    // The next one is refused before any token is spent.
    for _ in 0..3 {
        assert!(matches!(reader.open_channel().await, Err(CoreError::Network("channel reconnects too often"))));
    }
    assert_eq!(reader.token_count(Context::Subscribe), tokens - MAX_SHORT_CONNECTIONS);
    assert_eq!(relay.connections.load(Ordering::SeqCst), connections);
    assert_eq!(reader.diagnostics().channel.reconnects_deferred, 3);
    assert!(texts(&reader).is_empty());

    // Once the window has passed and the Poste behaves, the reader reads.
    tamper.garble_heads.store(false, Ordering::SeqCst);
    ahead.fetch_add(SHORT_CONNECTION_WINDOW_MS, Ordering::SeqCst);
    let mut conn = None;
    read_until(&mut reader, &mut conn, |c| texts(c) == ["one"]).await;
    ch.planes.cleanup().await;
}

/// A head signed and cosigned one leaf short of a revocation (several
/// leaves): the reader keeps the parts it has and applies the revocation
/// once the rest comes under the next head, instead of dropping it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_cut_inside_a_revocation_does_not_drop_it() {
    let mut ch = Channel::start().await;
    ch.alice_posts("one").await;
    ch.alice_posts("two").await;
    let tamper = Tamper::new(&ch);
    let (mut reader, _relay, _) = hostile_reader(&ch, &tamper, "reader").await;
    let mut conn = None;
    read_until(&mut reader, &mut conn, |c| texts(c) == ["one", "two"]).await;

    tamper.cut_next.store(true, Ordering::SeqCst);
    let revoke = ModeratorRevoke { moderator: ModeratorId(ch.alice.key_id()), last_valid_seq: 1, reason: RevokeReason::Compromised };
    let entry = ch.root_entry(EntryBody::ModeratorRevoke(revoke));
    let ack = ch.append(&entry).await.unwrap();
    assert!(ack.leaves >= 2, "a revocation spans several leaves");
    let end = ack.first_index + u64::from(ack.leaves);
    read_until(&mut reader, &mut conn, |c| c.channel_status().unwrap().tree_size == end - 1).await;
    assert_eq!(texts(&reader), ["one", "two"], "nothing applied from a cut entry");

    reader.close_channel(conn.take().unwrap()).await;
    read_until(&mut reader, &mut conn, |c| texts(c) == ["one"]).await;
    assert_eq!(reader.channel_status().unwrap().tree_size, end);
    assert_eq!(reader.diagnostics().channel.withdrawn, 1);
    assert_eq!(reader.diagnostics().channel.rejected_entries, 0);
    assert!(alarms(&mut reader).is_empty());
    ch.planes.cleanup().await;
}

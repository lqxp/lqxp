//! Post-compromise security of a 1:1 conversation under the key-update
//! rhythm: a copy of a client's state reads the conversation only until
//! that client's next self update, which comes after at most
//! `SELF_UPDATE_MESSAGES` messages counted in both directions.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use common::{epoch, received, Options, Peer, Planes};
use qxp_core::client::messaging::SELF_UPDATE_MESSAGES;
use qxp_core::client::Client;
use qxp_core::content::{self, Body};
use qxp_core::envelope::{open_envelope, open_object};
use qxp_core::label::EpochKeys;
use qxp_core::mls::{Group, Incoming, Members, Provider};
use qxp_core::model::AppContent;

/// Members above which labels are of the large class (default Poste
/// configuration).
const LARGE: usize = 32;

/// A passive attacker with a copy of a client's state blob and read
/// access to everything the Poste stores (feed items, objects).
///
/// OpenMLS refuses to decrypt a member's own messages, so the thief sees
/// the victim's messages only as envelopes it can open. That costs it
/// nothing after the victim's update: the new path secret is encrypted to
/// the peer's leaf alone.
struct Thief {
    provider: Provider,
    group: Group,
    /// Label keys of every epoch it followed (a commit that lost a race
    /// leads it to an epoch nobody writes in).
    keys: Vec<EpochKeys>,
    /// Feed position and epoch of the envelopes opened (both directions).
    opened: Vec<(u64, u64)>,
    /// Peer texts read, with their feed position.
    read: Vec<(u64, String)>,
}

impl Thief {
    fn new(blob: &[u8]) -> Self {
        let (state, provider) = qxp_core::client::open_state_blob(blob).unwrap();
        let group = Group::load(&provider, &state.groups[0].group_id).unwrap();
        let mut thief = Self {
            provider,
            group,
            keys: state.groups[0].epochs.iter().map(|r| r.keys.clone()).collect(),
            opened: Vec::new(),
            read: Vec::new(),
        };
        thief.derive();
        thief
    }

    fn derive(&mut self) {
        let keys = self.group.epoch_keys(&self.provider, LARGE).unwrap();
        if !self.keys.iter().any(|k| k.epoch == keys.epoch) {
            self.keys.push(keys);
        }
    }

    async fn observe(&mut self, planes: &Planes, seq: u64, label: &[u8; 32], envelope: &[u8]) {
        let Some(keys) = self.keys.iter().find(|k| k.matches(label)) else {
            return;
        };
        let epoch = keys.epoch;
        let key = keys.envelope_key(label).unwrap();
        let mls = open_envelope(&key, label, envelope).unwrap();
        self.opened.push((seq, epoch));
        let Ok(incoming) = self.group.process(&self.provider, &mls, Members::Certified) else {
            return;
        };
        let Incoming::Application { data, .. } = incoming else {
            return;
        };
        match content::decode_unnamed(&data).unwrap().body {
            Body::Content(AppContent::Text(text)) => self.read.push((seq, text.body)),
            Body::Handshake(reference) => {
                let (class, sealed) = object(planes, &reference.id).await;
                let commit = open_object(&reference, class, &sealed).unwrap();
                if let Ok(Incoming::CommitMerged { .. }) = self.group.process(&self.provider, &commit, Members::Certified) {
                    self.derive();
                }
            }
            Body::Content(_) | Body::Attachment(_) | Body::Call(_) | Body::HandshakeBundle(_) => {}
        }
    }
}

/// An object as the Poste stores it (the thief reads the database).
async fn object(planes: &Planes, id: &[u8; 32]) -> (u8, Vec<u8>) {
    use sqlx::Row;
    let mut db = planes.poste_db().await;
    let row = sqlx::query("SELECT class, content FROM objects WHERE id = $1")
        .bind(id.as_slice())
        .fetch_one(&mut db)
        .await
        .unwrap();
    (u8::try_from(row.get::<i16, _>("class")).unwrap(), row.get("content"))
}

async fn items_since(planes: &Planes, from_seq: u64) -> Vec<(u64, [u8; 32], Vec<u8>)> {
    use sqlx::Row;
    let mut db = planes.poste_db().await;
    sqlx::query("SELECT seq, label, envelope FROM feed_items WHERE seq >= $1 ORDER BY seq")
        .bind(i64::try_from(from_seq).unwrap())
        .fetch_all(&mut db)
        .await
        .unwrap()
        .iter()
        .map(|r| {
            (
                u64::try_from(r.get::<i64, _>("seq")).unwrap(),
                r.get::<Vec<u8>, _>("label").try_into().unwrap(),
                r.get("envelope"),
            )
        })
        .collect()
}

async fn step(c: &mut Client, feed: &mut qxp_core::client::feedconn::FeedConn) {
    let _ = c.maintenance().await;
    if c.sync_feed(feed, 200).await.unwrap() == qxp_core::client::feedconn::FeedStatus::Reconnect {
        *feed = c.connect_feed().await.unwrap();
    }
}

fn quiet(c: &Client) -> bool {
    let s = c.state();
    s.pending.is_empty() && s.ext.held.is_empty() && !s.groups[0].self_update_due(qxp_planes::now_ms())
}

fn last_update(c: &Client) -> u64 {
    c.state().groups[0].last_update_ms
}

fn counter(c: &Client) -> u32 {
    c.state().groups[0].msgs_since_update
}

/// Runs both clients until every deposit is ordered, no update is due and
/// both are in the same epoch. Returns the epochs `a` went through by its
/// own commits in the meantime: (epoch before the step, epoch after).
async fn settle(a: &mut Peer, b: &mut Peer) -> Vec<(u64, u64)> {
    let mut own = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(quiet(&a.client) && quiet(&b.client) && epoch(&a.client) == epoch(&b.client)) {
        assert!(
            Instant::now() < deadline,
            "never settled: A {:?}; B {:?}",
            a.client.diagnostics(),
            b.client.diagnostics()
        );
        let mark = (epoch(&a.client), last_update(&a.client));
        step(&mut a.client, &mut a.feed).await;
        note_update(&a.client, mark, &mut own);
        step(&mut b.client, &mut b.feed).await;
    }
    own
}

/// Records an update of `c` since `mark` (epoch, last update time): A's
/// own commit takes effect in whichever step reads it back.
fn note_update(c: &Client, mark: (u64, u64), own: &mut Vec<(u64, u64)>) {
    if last_update(c) != mark.1 {
        own.push((mark.0, epoch(c)));
    }
}

/// Sends `text` from `from` and runs both until it arrived and they
/// settled. Returns A's updates as [`settle`] does, those taking effect
/// before the text arrived included.
async fn exchange(a: &mut Peer, b: &mut Peer, from_a: bool, text: &str) -> Vec<(u64, u64)> {
    let mut own = Vec::new();
    let sender = if from_a { &mut *a } else { &mut *b };
    sender.client.send_text(&sender.contact, text).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let receiver = if from_a { &*b } else { &*a };
        if received(&receiver.client, &receiver.contact, text) {
            break;
        }
        assert!(Instant::now() < deadline, "{text} never arrived: {:?}", receiver.client.diagnostics());
        let mark = (epoch(&a.client), last_update(&a.client));
        if from_a {
            step(&mut a.client, &mut a.feed).await;
            step(&mut b.client, &mut b.feed).await;
        } else {
            step(&mut b.client, &mut b.feed).await;
            step(&mut a.client, &mut a.feed).await;
        }
        note_update(&a.client, mark, &mut own);
    }
    own.extend(settle(a, b).await);
    own
}

/// A thief copies A's state. B then writes 110 of the next 120 messages:
/// A's update comes from the messages it receives, after at most
/// `SELF_UPDATE_MESSAGES` since its last one. The thief reads exactly B's
/// messages written before that update (it follows B's own updates, whose
/// path secrets are encrypted to A's stolen leaf) and none after; it
/// cannot even compute the labels of the later ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stolen_state_reads_until_the_next_self_update_only() {
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        ..Options::default()
    })
    .await;
    let (mut a, mut b) = common::pair(&planes).await;
    exchange(&mut a, &mut b, true, "before-theft").await;

    let blob = a.client.export_state().unwrap();
    let theft_seq = u64::try_from(common::next_seq(&planes).await).unwrap();
    let theft_epoch = epoch(&a.client);
    let counted_at_theft = counter(&a.client);
    assert!(counted_at_theft < SELF_UPDATE_MESSAGES);

    // (text, from A, epoch the sender wrote it in)
    let mut sent: Vec<(String, bool, u64)> = Vec::new();
    let mut a_updates: Vec<(u64, u64)> = Vec::new();
    for i in 1..=120 {
        let from_a = i % 12 == 0;
        let text = format!("m-{i:03}");
        let written_in = if from_a { epoch(&a.client) } else { epoch(&b.client) };
        a_updates.extend(exchange(&mut a, &mut b, from_a, &text).await);
        sent.push((text, from_a, written_in));
    }

    let mut thief = Thief::new(&blob);
    for (seq, label, envelope) in items_since(&planes, theft_seq).await {
        thief.observe(&planes, seq, &label, &envelope).await;
    }
    let stuck_in = thief.opened.iter().map(|(_, e)| *e).max().unwrap();
    let opened: Vec<u64> = thief.opened.iter().map(|(s, _)| *s).collect();

    let &(heal_from, heal_to) = a_updates.first().expect("A never updated");
    assert!(
        heal_from <= stuck_in && stuck_in < heal_to,
        "the thief stopped in epoch {stuck_in}, A's first update went from {heal_from} to {heal_to}"
    );
    assert!(stuck_in >= theft_epoch);

    let seq_of: HashMap<String, u64> = b.client.messages(&b.contact).into_iter().map(|m| (m.text().unwrap().to_owned(), m.seq.unwrap().0)).collect();
    let labels: HashMap<u64, [u8; 32]> = items_since(&planes, theft_seq).await.into_iter().map(|(s, l, _)| (s, l)).collect();
    let readable: Vec<&(String, bool, u64)> = sent.iter().filter(|(_, _, e)| *e <= stuck_in).collect();
    let healed: Vec<&(String, bool, u64)> = sent.iter().filter(|(_, _, e)| *e > stuck_in).collect();
    println!(
        "A counted {counted_at_theft} at the theft; thief read {} of {} messages after it, {} unreadable; \
         A's updates {a_updates:?}",
        readable.len(),
        sent.len(),
        healed.len()
    );

    let expected: Vec<String> = readable.iter().filter(|(_, from_a, _)| !from_a).map(|(t, _, _)| t.clone()).collect();
    let got: Vec<String> = thief.read.iter().map(|(_, t)| t.clone()).filter(|t| t.starts_with("m-")).collect();
    assert!(!expected.is_empty(), "nothing was readable before the update");
    assert_eq!(got, expected, "the thief reads B's messages up to A's update, and only those");
    // Both directions count toward A's update.
    assert!(
        readable.len() <= usize::try_from(SELF_UPDATE_MESSAGES - counted_at_theft).unwrap(),
        "{} messages readable after the theft",
        readable.len()
    );
    assert!(healed.len() >= 60, "too few messages after the update: {}", healed.len());
    for (text, _, _) in &healed {
        let label = labels[&seq_of[text]];
        assert!(!thief.keys.iter().any(|k| k.matches(&label)), "the thief can recognise the label of {text}");
        assert!(!opened.contains(&seq_of[text]), "the thief opened {text}");
    }
    for (text, _, _) in &readable {
        assert!(opened.contains(&seq_of[text]), "the thief could not open {text}");
    }
    assert!(a.client.diagnostics().drops == qxp_core::model::DropCounts::default(), "{:?}", a.client.diagnostics());
    assert!(b.client.diagnostics().drops == qxp_core::model::DropCounts::default(), "{:?}", b.client.diagnostics());
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Both rhythm counters are part of the persisted state: after a restart
/// of both clients the update still comes at the 50th message since the
/// last one, not 50 messages after the restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rhythm_counters_survive_a_restart() {
    let planes = Planes::start(Options {
        tokens_per_minute: 10_000,
        ..Options::default()
    })
    .await;
    let (mut a, mut b) = common::pair(&planes).await;
    settle(&mut a, &mut b).await;
    let (a0, b0) = (counter(&a.client), counter(&b.client));
    let epoch0 = epoch(&a.client);
    const BEFORE_RESTART: u32 = 30;
    assert!(a0.max(b0) + BEFORE_RESTART < SELF_UPDATE_MESSAGES);
    for i in 1..=BEFORE_RESTART {
        exchange(&mut a, &mut b, i % 3 != 0, &format!("r-{i:03}")).await;
    }
    assert_eq!(epoch(&a.client), epoch0);
    assert_eq!((counter(&a.client), counter(&b.client)), (a0 + BEFORE_RESTART, b0 + BEFORE_RESTART));

    let (a_blob, b_blob) = (a.client.export_state().unwrap(), b.client.export_state().unwrap());
    a.feed.close().await;
    b.feed.close().await;
    let restart = |blob: &[u8]| Client::new(planes.client_config(), common::NativePlatform::boxed(), Some(blob)).unwrap();
    a.client = restart(&a_blob);
    b.client = restart(&b_blob);
    a.feed = a.client.connect_feed().await.unwrap();
    b.feed = b.client.connect_feed().await.unwrap();
    assert_eq!((counter(&a.client), counter(&b.client)), (a0 + BEFORE_RESTART, b0 + BEFORE_RESTART));

    let left = SELF_UPDATE_MESSAGES - (a0.max(b0) + BEFORE_RESTART);
    for i in 1..=left {
        assert_eq!(epoch(&a.client), epoch0, "an update came {} messages early", left - i + 1);
        exchange(&mut a, &mut b, i % 3 == 0, &format!("s-{i:03}")).await;
    }
    assert!(epoch(&a.client) > epoch0, "no update at the 50th message");
    assert_eq!(epoch(&b.client), epoch(&a.client));
    assert!(counter(&a.client) < SELF_UPDATE_MESSAGES && counter(&b.client) < SELF_UPDATE_MESSAGES);
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

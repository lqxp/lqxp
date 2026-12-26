//! What reaches the server for a verified contact whose key changed, one
//! way of sending at a time: counted on the server, not read from the
//! client's answers. Uses only what the core had before the hold, so it
//! runs on that core too, where every one of them leaves.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{next_seq, pair_with_config, received, send, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::client::contacts::QrCheck;
use qxp_core::client::forward::ForwardSource;
use qxp_core::client::{Client, ClientConfig};
use qxp_core::model::{CallMedia, CallState, ConversationId, Emoji, ExpiryTimer, FileKind, GroupKind, MessageId, OutgoingAttachment, OutgoingContent, Profile, Reaction};
use sqlx::Row;

const AUDIO: CallMedia = CallMedia { audio: true, video: false, screen: false };

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

fn file() -> OutgoingAttachment {
    OutgoingAttachment { kind: FileKind::File, mime: "application/octet-stream".into(), name: None, waveform: None }
}

/// Feed items and stored objects: any of the two growing means bytes left.
async fn stored(planes: &Planes) -> (i64, i64) {
    let mut db = planes.poste_db().await;
    let objects = sqlx::query("SELECT COUNT(*) AS n FROM objects").fetch_one(&mut db).await.unwrap().get("n");
    (next_seq(planes).await, objects)
}

struct Watch<'a> {
    planes: &'a Planes,
    before: (i64, i64),
    left: Vec<String>,
    round: &'static str,
}

impl Watch<'_> {
    async fn start(&mut self) {
        self.before = stored(self.planes).await;
    }

    /// Runs the background sends whose names are `due` as if their time
    /// had come, then notes `what` if anything reached the server.
    async fn done(&mut self, bob: &mut Client, what: &str, due: &[&str]) {
        for _ in 0..3 {
            for name in due.iter().chain(&["send_at", "flush"]) {
                bob.overdue_now(name);
            }
            let _ = bob.maintenance().await;
        }
        if stored(self.planes).await != self.before {
            self.left.push(format!("{}{what}", self.round));
        }
        self.start().await;
    }
}

/// Every way to send to alice, once each.
async fn every_way(w: &mut Watch<'_>, bob: &mut Client, contact: &str, group: ConversationId, ours: MessageId, theirs: MessageId) {
    let to = ConversationId::from_text(contact).unwrap();
    let like = Reaction { target: theirs, emoji: Emoji::parse("👍").unwrap(), add: true };
    w.start().await;
    let _ = bob.send_text(contact, "text").await;
    w.done(bob, "text", &[]).await;
    let _ = bob.send_reply(contact, "reply", Some(theirs)).await;
    w.done(bob, "reply", &[]).await;
    let _ = bob.send(to, say("typed")).await;
    w.done(bob, "typed content", &[]).await;
    let _ = bob.send_silently(to, say("silent")).await;
    w.done(bob, "silent text", &[]).await;
    let _ = bob.edit_message(to, ours, "edited").await;
    w.done(bob, "edit", &[]).await;
    let _ = bob.react(to, like).await;
    w.done(bob, "reaction", &[]).await;
    let _ = bob.pin_message(to, theirs).await;
    w.done(bob, "pin", &[]).await;
    let _ = bob.set_expiry_timer(to, ExpiryTimer::Min1).await;
    w.done(bob, "timer", &[]).await;
    let _ = bob.forward_message(ForwardSource { message: theirs, data: None, thumbnail: None }, &[to]).await;
    w.done(bob, "forward", &[]).await;
    let _ = bob.send_attachment(to, file(), vec![7; 2_000], None);
    w.done(bob, "file", &[]).await;
    // The card of an invitation is an object of its own: counted too.
    let _ = bob.invite_contacts_to_group(group, &[contact.to_owned()]).await;
    w.done(bob, "group invitation", &[]).await;
    let called = bob.start_call(contact, AUDIO).await;
    w.done(bob, "call", &[]).await;
    if let Ok(call) = called {
        let _ = bob.cancel_call(&call).await;
    }
    w.done(bob, "call cancelled", &[]).await;
    if bob.typing(to).await == Ok(true) {
        w.left.push(format!("{}typing", w.round));
    }
    let _ = bob.delete_for_everyone(to, &[ours]).await;
    w.done(bob, "delete for everyone", &[]).await;
}

async fn restarted(bob: &mut Peer, config: &ClientConfig) {
    let (saved, store) = (bob.client.export_state().unwrap(), bob.client.export_message_store().unwrap());
    bob.client = Client::new(config.clone(), NativePlatform::boxed(), Some(&saved)).unwrap();
    bob.client.import_message_store(&store).unwrap();
    let feed = bob.client.connect_feed().await.unwrap();
    std::mem::replace(&mut bob.feed, feed).close().await;
}

/// Alice calls; Bob, asked for his answer, gives it.
async fn answered(w: &mut Watch<'_>, alice: &mut Peer, bob: &mut Peer, accept: bool) {
    let call = alice.client.start_call(&alice.contact, AUDIO).await.unwrap();
    let _ = alice.client.maintenance().await;
    let rings = |c: &Client| c.calls().iter().find(|v| v.state == CallState::Ringing).map(|v| v.call);
    sync_until(&mut bob.client, &mut bob.feed, "bob rings", |c| rings(c).is_some()).await;
    let ringing = rings(&bob.client).unwrap();
    w.start().await;
    if accept {
        let _ = bob.client.accept_call(&ringing).await;
        let _ = bob.client.connect_call(&ringing).await;
    } else {
        let _ = bob.client.decline_call(&ringing).await;
    }
    w.done(&mut bob.client, if accept { "call answered" } else { "call declined" }, &[]).await;
    let _ = alice.client.cancel_call(&call).await;
    let _ = alice.client.maintenance().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_byte_reaches_the_server_for_a_changed_key_whatever_the_way() {
    let planes = Planes::start(Options::default()).await;
    let mut config = planes.client_config();
    config.send_delay_ms = Some((600_000, 600_000));
    config.receipt_delay_ms = Some((600_000, 600_000));
    config.profile_delay_ms = (600_000, 600_000);
    let (mut alice, mut bob) = pair_with_config(&planes, config.clone()).await;
    let to_alice = bob.contact.clone();
    let to = ConversationId::from_text(&to_alice).unwrap();
    let group = bob.client.create_group("Lunch", GroupKind::Classic).unwrap();

    bob.client.send_text(&to_alice, "before").await.unwrap();
    bob.client.overdue_now("send_at");
    bob.client.maintenance().await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "before", |c| received(c, &c.contacts()[0].id, "before")).await;
    send(&mut alice.client, &alice.contact, "from alice").await;
    sync_until(&mut bob.client, &mut bob.feed, "alice's text", |c| received(c, &to_alice, "from alice")).await;
    let ours = bob.client.messages(&to_alice).iter().find(|m| m.text() == Some("before")).unwrap().id;
    let theirs = bob.client.messages(&to_alice).iter().find(|m| m.text() == Some("from alice")).unwrap().id;

    // Verified by scanning alice's code.
    let shown = alice.client.safety_qr(&alice.contact).unwrap();
    assert_eq!(bob.client.verify_qr(&to_alice, &shown).unwrap(), QrCheck::Match);

    // Waiting to leave when the key changes: a text, a receipt, a profile,
    // and a file whose first chunk is already there.
    bob.client.send_text(&to_alice, "queued").await.unwrap();
    let mut settings = bob.client.settings();
    settings.read_receipts = true;
    bob.client.set_settings(settings);
    let profile = Profile { display_name: "Bob".into(), bio: Some("Cello.".into()), ..Profile::default() };
    bob.client.set_profile(profile).unwrap();
    alice.client.rotate_contact_key(&alice.contact).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "rotation merged", |c| c.diagnostics().kt.rotations == 1).await;
    let before = stored(&planes).await;
    bob.client.send_attachment(to, file(), vec![7; 3_000_000], None).unwrap();
    assert!(bob.client.transfer_step().await.unwrap(), "more chunks to come");
    assert!(stored(&planes).await.1 > before.1, "the upload has begun");
    // After the sends above: they would have carried it.
    bob.client.mark_read(to, theirs).unwrap();
    // The feed alone, without the background work that uploads the rest.
    let old = bob.client.contacts()[0].peer_ik;
    while bob.client.contacts()[0].peer_ik == old {
        bob.client.sync_feed(&mut bob.feed, 500).await.unwrap();
    }

    let mut w = Watch { planes: &planes, before: (0, 0), left: Vec::new(), round: "" };
    w.start().await;
    let _ = bob.client.transfer_step().await;
    w.done(&mut bob.client, "upload in progress", &[]).await;
    w.done(&mut bob.client, "queued text", &[]).await;
    assert!(bob.client.overdue_now("receipts") || !w.left.is_empty(), "a receipt waits");
    w.done(&mut bob.client, "receipt", &["receipts"]).await;
    w.done(&mut bob.client, "profile", &["profile"]).await;
    every_way(&mut w, &mut bob.client, &to_alice, group, ours, theirs).await;
    answered(&mut w, &mut alice, &mut bob, false).await;
    answered(&mut w, &mut alice, &mut bob, true).await;

    restarted(&mut bob, &config).await;
    w.round = "after a restart: ";
    w.start().await;
    w.done(&mut bob.client, "queued text, receipt and profile", &["receipts", "profile"]).await;
    every_way(&mut w, &mut bob.client, &to_alice, group, ours, theirs).await;
    assert_eq!(w.left, Vec::<String>::new(), "left for a key nobody confirmed");
    planes.cleanup().await;
}

/// A receipt rides on any other message when it can: here nothing else
/// leaves, so it would leave alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_never_reaches_the_server_for_a_changed_key() {
    let planes = Planes::start(Options::default()).await;
    let mut config = planes.client_config();
    config.receipt_delay_ms = Some((600_000, 600_000));
    let (mut alice, mut bob) = pair_with_config(&planes, config).await;
    let to_alice = bob.contact.clone();
    let to = ConversationId::from_text(&to_alice).unwrap();
    let shown = alice.client.safety_qr(&alice.contact).unwrap();
    assert_eq!(bob.client.verify_qr(&to_alice, &shown).unwrap(), QrCheck::Match);
    let mut settings = bob.client.settings();
    settings.read_receipts = true;
    bob.client.set_settings(settings);
    send(&mut alice.client, &alice.contact, "from alice").await;
    sync_until(&mut bob.client, &mut bob.feed, "alice's text", |c| received(c, &to_alice, "from alice")).await;
    let theirs = bob.client.messages(&to_alice).iter().find(|m| m.text() == Some("from alice")).unwrap().id;
    alice.client.rotate_contact_key(&alice.contact).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "rotation merged", |c| c.diagnostics().kt.rotations == 1).await;
    bob.client.mark_read(to, theirs).unwrap();
    let old = bob.client.contacts()[0].peer_ik;
    while bob.client.contacts()[0].peer_ik == old {
        bob.client.sync_feed(&mut bob.feed, 500).await.unwrap();
    }
    let mut w = Watch { planes: &planes, before: (0, 0), left: Vec::new(), round: "" };
    w.start().await;
    w.done(&mut bob.client, "anything else", &[]).await;
    assert!(bob.client.overdue_now("receipts"), "a receipt waits");
    w.done(&mut bob.client, "receipt", &["receipts"]).await;
    assert_eq!(w.left, Vec::<String>::new(), "left for a key nobody confirmed");
    planes.cleanup().await;
}

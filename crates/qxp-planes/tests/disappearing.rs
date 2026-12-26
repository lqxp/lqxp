//! Disappearing messages (EPH) in one-to-one conversations on the real
//! planes: a one-minute timer erases a message from both devices and from
//! what each would write to its vault; a device that was offline erases
//! it on arrival, counting from when it was sent; timer changes from
//! either side take effect in feed order, and forged or repeated changes
//! change nothing; a sender clock behind does not cut the lifetime on a
//! live receiver; a new conversation takes the default timer.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use common::{pair_with, received, send, sync_until, NativePlatform, Peer, Planes};
use qxp_core::client::{Client, ClientEvent};
use qxp_core::model::{
    AppContent, ContentType, ConversationId, ExpiryTimer, MessageRecord, OutgoingContent, StoredContent,
};
use qxp_core::{proto, CoreError};

const MINUTE: u64 = 60_000;

fn conversation(contact: &str) -> ConversationId {
    ConversationId::from_text(contact).unwrap()
}

fn text_record(client: &Client, contact: &str, text: &str) -> Option<MessageRecord> {
    client.messages(contact).into_iter().find(|m| m.text() == Some(text))
}

fn timer_lines(client: &Client, contact: &str) -> Vec<(bool, ExpiryTimer)> {
    client
        .messages(contact)
        .into_iter()
        .filter_map(|m| match m.content {
            StoredContent::ExpiryChange { timer } => Some((m.from_me(), timer)),
            _ => None,
        })
        .collect()
}

/// A pair whose clocks the test moves.
async fn shifted_pair(planes: &Planes) -> (Peer, Arc<AtomicU64>, Peer, Arc<AtomicU64>) {
    let (oa, ob) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (a, b) = pair_with(planes, NativePlatform::shifted(oa.clone()), NativePlatform::shifted(ob.clone())).await;
    (a, oa, b, ob)
}

/// The vault as the web client keeps it: one entry per page, written or
/// deleted as `exportMessagePages` says.
fn write_pages(vault: &mut BTreeMap<(ConversationId, u32), Vec<u8>>, client: &mut Client) {
    for page in client.export_message_pages().unwrap() {
        match page.bytes {
            Some(bytes) => vault.insert((page.conversation, page.index), bytes),
            None => vault.remove(&(page.conversation, page.index)),
        };
    }
}

fn holds(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle.as_bytes())
}

fn vault_holds(vault: &BTreeMap<(ConversationId, u32), Vec<u8>>, state: &[u8], needle: &str) -> bool {
    vault.values().any(|page| holds(page, needle)) || holds(state, needle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_minute_timer_erases_both_sides_and_their_vaults() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, clock_a, mut b, clock_b) = shifted_pair(&planes).await;
    let (ca, cb) = (conversation(&a.contact), conversation(&b.contact));
    send(&mut a.client, &a.contact, "kept for ever").await;

    a.client.send(ca, OutgoingContent::ExpiryChange { timer: ExpiryTimer::Min1 }).await.unwrap();
    assert_eq!(a.client.expiry_timer(ca).unwrap(), ExpiryTimer::Min1, "shown at once");
    assert_eq!(a.client.set_expiry_timer(ca, ExpiryTimer::Min1).await.unwrap_err(), CoreError::Invalid);
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "b gets the timer", |c| c.expiry_timer(cb).unwrap() == ExpiryTimer::Min1).await;
    assert!(received(&b.client, &b.contact, "kept for ever"));

    send(&mut a.client, &a.contact, "this will vanish").await;
    sync_until(&mut b.client, &mut b.feed, "b has it", |c| received(c, &b.contact, "this will vanish")).await;
    send(&mut b.client, &b.contact, "so will this").await;
    sync_until(&mut a.client, &mut a.feed, "a has b's and its own ordered", |c| {
        received(c, &a.contact, "so will this") && c.pending_deposits() == 0
    })
    .await;
    sync_until(&mut b.client, &mut b.feed, "b's own is ordered", |c| c.pending_deposits() == 0).await;

    // The change shows as a line on both sides; each message carries its
    // time, one minute after its checkpoint at most.
    assert_eq!(timer_lines(&a.client, &a.contact), [(true, ExpiryTimer::Min1)]);
    assert_eq!(timer_lines(&b.client, &b.contact), [(false, ExpiryTimer::Min1)]);
    let line = b.client.messages(&b.contact).into_iter().find(|m| matches!(m.content, StoredContent::ExpiryChange { .. })).unwrap();
    let view = b.client.message_views(&[line]).remove(0);
    assert!(matches!(view.content, AppContent::ExpiryChange(c) if c.timer == ExpiryTimer::Min1));
    for (client, contact) in [(&a.client, &a.contact), (&b.client, &b.contact)] {
        assert_eq!(text_record(client, contact, "kept for ever").unwrap().expires_at_ms, None, "before the change");
        for text in ["this will vanish", "so will this"] {
            let m = text_record(client, contact, text).unwrap();
            let (expires, committed) = (m.expires_at_ms.unwrap(), m.committed_at_ms.unwrap());
            assert!(expires <= committed + MINUTE && expires + 10_000 >= committed + MINUTE, "{text}: {expires} vs {committed}");
            assert_eq!(client.message_views(&[m]).remove(0).expires_at_ms, Some(expires));
        }
    }

    let (mut vault_a, mut vault_b) = (BTreeMap::new(), BTreeMap::new());
    write_pages(&mut vault_a, &mut a.client);
    write_pages(&mut vault_b, &mut b.client);
    assert!(vault_holds(&vault_a, &[], "this will vanish") && vault_holds(&vault_b, &[], "so will this"));

    // One minute and a few seconds later on both devices.
    a.client.drain_events();
    b.client.drain_events();
    clock_a.store(MINUTE + 5_000, Ordering::SeqCst);
    clock_b.store(MINUTE + 5_000, Ordering::SeqCst);
    let _ = a.client.maintenance().await;
    let _ = b.client.maintenance().await;
    for p in [&mut a, &mut b] {
        for text in ["this will vanish", "so will this"] {
            assert!(text_record(&p.client, &p.contact, text).is_none(), "{text} still shown");
        }
        assert!(text_record(&p.client, &p.contact, "kept for ever").is_some());
        let expired = p.client.drain_events().into_iter().filter(|e| matches!(e, ClientEvent::MessageExpired { .. })).count();
        assert_eq!(expired, 2);
    }
    write_pages(&mut vault_a, &mut a.client);
    write_pages(&mut vault_b, &mut b.client);
    let (state_a, state_b) = (a.client.export_state().unwrap(), b.client.export_state().unwrap());
    for text in ["this will vanish", "so will this"] {
        assert!(!vault_holds(&vault_a, &state_a, text), "{text} left in a's vault");
        assert!(!vault_holds(&vault_b, &state_b, text), "{text} left in b's vault");
    }
    assert!(vault_holds(&vault_a, &state_a, "kept for ever"));
    // Reloaded from that vault, nothing comes back.
    let mut reloaded = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&state_b)).unwrap();
    for page in vault_b.values() {
        reloaded.import_message_store(page).unwrap();
    }
    assert!(text_record(&reloaded, &b.contact, "this will vanish").is_none());
    assert_eq!(timer_lines(&reloaded, &b.contact), [(false, ExpiryTimer::Min1)]);

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_receiver_erases_on_arrival_from_the_sending_time() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, _clock_a, mut b, clock_b) = shifted_pair(&planes).await;
    let (ca, cb) = (conversation(&a.contact), conversation(&b.contact));
    // B is caught up, then goes offline.
    send(&mut a.client, &a.contact, "before").await;
    sync_until(&mut b.client, &mut b.feed, "b is caught up", |c| received(c, &b.contact, "before")).await;
    b.client.sync_feed(&mut b.feed, 500).await.unwrap();
    let caught_up = b.client.state().ext.caught_up_ms;
    assert!(caught_up > 0);
    b.feed.close().await;

    a.client.set_expiry_timer(ca, ExpiryTimer::Min1).await.unwrap();
    send(&mut a.client, &a.contact, "gone before you look").await;
    sync_until(&mut a.client, &mut a.feed, "a's are ordered", |c| c.pending_deposits() == 0).await;
    let sent = text_record(&a.client, &a.contact, "gone before you look").unwrap();

    // B comes back two minutes later: the message ran out while it was
    // away, counted from when it was sent; it is never shown. The timer
    // change itself is a line, never erased.
    clock_b.store(2 * MINUTE, Ordering::SeqCst);
    b.feed = b.client.connect_feed().await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "b gets the change", |c| c.expiry_timer(cb).unwrap() == ExpiryTimer::Min1).await;
    sync_until(&mut b.client, &mut b.feed, "b drops the text", |c| c.diagnostics().drops.expired_on_arrival == 1).await;
    assert!(text_record(&b.client, &b.contact, "gone before you look").is_none());
    assert!(!b.client.drain_events().iter().any(|e| matches!(e, ClientEvent::Message { message_id, .. } if *message_id == sent.id.to_text())));
    assert_eq!(timer_lines(&b.client, &b.contact), [(false, ExpiryTimer::Min1)]);

    // Back to the real time, a message sent now lives its minute on B.
    clock_b.store(0, Ordering::SeqCst);
    send(&mut a.client, &a.contact, "fresh").await;
    sync_until(&mut b.client, &mut b.feed, "b has the fresh one", |c| received(c, &b.contact, "fresh")).await;
    let fresh = text_record(&b.client, &b.contact, "fresh").unwrap();
    let left = fresh.expires_at_ms.unwrap() - fresh.committed_at_ms.unwrap();
    assert!(left <= MINUTE && left + 10_000 >= MINUTE, "{left}");
    assert_eq!(b.client.diagnostics().drops.expired_on_arrival, 1);

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timer_changes_follow_feed_order_and_forged_ones_change_nothing() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, _ca_clock, mut b, _cb_clock) = shifted_pair(&planes).await;
    let (ca, cb) = (conversation(&a.contact), conversation(&b.contact));

    // Both change at once: whichever the feed orders last wins on both.
    a.client.set_expiry_timer(ca, ExpiryTimer::Hour1).await.unwrap();
    b.client.set_expiry_timer(cb, ExpiryTimer::Day1).await.unwrap();
    let _ = a.client.maintenance().await;
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "a sees both", |c| timer_lines(c, &a.contact).len() == 2 && c.pending_deposits() == 0).await;
    sync_until(&mut b.client, &mut b.feed, "b sees both", |c| timer_lines(c, &b.contact).len() == 2 && c.pending_deposits() == 0).await;
    let (on_a, on_b) = (a.client.expiry_timer(ca).unwrap(), b.client.expiry_timer(cb).unwrap());
    assert_eq!(on_a, on_b, "one order for both sides");
    assert!(on_a == ExpiryTimer::Hour1 || on_a == ExpiryTimer::Day1);
    let winner = on_a.duration_ms().unwrap();

    send(&mut b.client, &b.contact, "under the winner").await;
    sync_until(&mut a.client, &mut a.feed, "a has it", |c| received(c, &a.contact, "under the winner")).await;
    let m = text_record(&a.client, &a.contact, "under the winner").unwrap();
    let lifetime = m.expires_at_ms.unwrap() - m.committed_at_ms.unwrap();
    assert!(lifetime <= winner && lifetime + 10_000 >= winner, "{lifetime} vs {winner}");

    // Valid MLS from B: the timer already in force again (a replay under
    // a new id), a timer number no client knows, Off written out.
    let code = ContentType::ExpiryChange.code();
    let same = proto::encode(&proto::ExpiryChangeBody { timer: on_a.code() });
    b.client.send_content(&b.contact, code, 1, same).await.unwrap();
    b.client.send_content(&b.contact, code, 1, proto::encode(&proto::ExpiryChangeBody { timer: 9 })).await.unwrap();
    b.client.send_content(&b.contact, code, 1, vec![0x08, 0x00]).await.unwrap();
    // Then off, for real: what follows is kept.
    b.client.set_expiry_timer(cb, ExpiryTimer::Off).await.unwrap();
    send(&mut b.client, &b.contact, "kept again").await;
    sync_until(&mut a.client, &mut a.feed, "a has the last", |c| received(c, &a.contact, "kept again")).await;
    let drops = a.client.diagnostics().drops;
    assert_eq!((drops.duplicates, drops.malformed), (1, 2));
    assert_eq!(timer_lines(&a.client, &a.contact).len(), 3);
    assert_eq!(a.client.expiry_timer(ca).unwrap(), ExpiryTimer::Off);
    assert_eq!(text_record(&a.client, &a.contact, "kept again").unwrap().expires_at_ms, None);
    assert!(text_record(&a.client, &a.contact, "under the winner").unwrap().expires_at_ms.is_some(), "not retroactive");

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sender_clock_behind_keeps_its_minute_on_a_live_receiver() {
    use qxp_core::client::expiry::LIVE_DELIVERY_MS;
    let planes = Planes::start(common::Options::one_slot()).await;
    let (mut a, clock_a, mut b, _clock_b) = shifted_pair(&planes).await;
    let (ca, cb) = (conversation(&a.contact), conversation(&b.contact));
    a.client.set_expiry_timer(ca, ExpiryTimer::Min1).await.unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "b gets the timer", |c| c.expiry_timer(cb).unwrap() == ExpiryTimer::Min1).await;
    sync_until(&mut a.client, &mut a.feed, "a's change is ordered", |c| c.pending_deposits() == 0).await;
    // B follows the feed with nothing new for 20 s: no checkpoint comes in
    // that time (one every 15 minutes when idle).
    b.client.sync_feed(&mut b.feed, 20_000).await.unwrap();

    // A's clock runs five minutes late.
    clock_a.store(0u64.wrapping_sub(5 * MINUTE), Ordering::SeqCst);
    send(&mut a.client, &a.contact, "sent by a late clock").await;
    sync_until(&mut b.client, &mut b.feed, "b has it", |c| received(c, &b.contact, "sent by a late clock")).await;
    let m = text_record(&b.client, &b.contact, "sent by a late clock").unwrap();
    let left = m.expires_at_ms.unwrap() - m.committed_at_ms.unwrap();
    // It lives from shortly before its checkpoint, not from B's last
    // checkpoint 20 s earlier nor from A's clock.
    assert!(left <= MINUTE && left + LIVE_DELIVERY_MS >= MINUTE, "{left}");
    assert_eq!(b.client.diagnostics().drops.expired_on_arrival, 0);

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_conversation_starts_with_the_default_timer() {
    use qxp_core::model::Settings;
    let planes = Planes::start(common::Options::default()).await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "alice long password", "Alice").await.unwrap();
    bob.register("bob", "bob long password", "Bob").await.unwrap();
    // Alice invites, Bob accepts: each sends its default when the
    // conversation opens, on its own path.
    alice.set_settings(Settings { default_timer: ExpiryTimer::Day1, ..Settings::default() });
    bob.set_settings(Settings { default_timer: ExpiryTimer::Hour1, ..Settings::default() });
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let link = alice.create_invite().await.unwrap();
    let bob_contact = bob.accept_invite(&link).await.unwrap();
    let cb = conversation(&bob_contact);
    assert_eq!(bob.expiry_timer(cb).unwrap(), ExpiryTimer::Hour1, "shown at once");
    sync_until(&mut alice, &mut alice_feed, "alice joins", |c| !c.contacts().is_empty()).await;
    let alice_contact = alice.contacts()[0].id.clone();
    let ca = conversation(&alice_contact);
    let both = |c: &Client, contact: &str| timer_lines(c, contact).len() == 2 && c.pending_deposits() == 0;
    sync_until(&mut alice, &mut alice_feed, "alice sees both", |c| both(c, &alice_contact)).await;
    sync_until(&mut bob, &mut bob_feed, "bob sees both", |c| both(c, &bob_contact)).await;
    let mut lines = timer_lines(&alice, &alice_contact);
    lines.sort_by_key(|(mine, _)| !mine);
    assert_eq!(lines, [(true, ExpiryTimer::Day1), (false, ExpiryTimer::Hour1)]);
    let (on_a, on_b) = (alice.expiry_timer(ca).unwrap(), bob.expiry_timer(cb).unwrap());
    assert_eq!(on_a, on_b, "the change ordered last wins on both sides");

    send(&mut bob, &bob_contact, "under the default").await;
    sync_until(&mut alice, &mut alice_feed, "alice has it", |c| received(c, &alice_contact, "under the default")).await;
    let m = text_record(&alice, &alice_contact, "under the default").unwrap();
    let lifetime = m.expires_at_ms.unwrap() - m.committed_at_ms.unwrap();
    let timer = on_a.duration_ms().unwrap();
    assert!(lifetime <= timer && lifetime + 10_000 >= timer, "{lifetime} vs {timer}");

    alice_feed.close().await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// Signed in on a new device, the user has not chosen a profile yet: a
/// conversation someone else starts, or one started here, takes no timer.
/// The one of the profile starts with the choice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conversation_before_the_choice_of_a_profile_has_no_timer() {
    use qxp_core::model::PrivacyProfile;
    let planes = Planes::start(common::Options::default()).await;
    let new = || Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let (mut phone, mut laptop) = (new(), new());
    phone.register("alice", "alice long password", "Alice").await.unwrap();
    laptop.login("alice", "alice long password").await.unwrap();
    assert_eq!(laptop.settings().default_timer, ExpiryTimer::Day1, "strict meanwhile");
    let mut feed = laptop.connect_feed().await.unwrap();
    for (name, chosen) in [("bob", false), ("carol", true)] {
        let mut peer = new();
        peer.register(name, "a peer long password", name).await.unwrap();
        if chosen {
            laptop.apply_privacy_profile(PrivacyProfile::Maximum);
        }
        let known = laptop.contacts().len();
        let expected = if chosen { ExpiryTimer::Day1 } else { ExpiryTimer::Off };
        // Theirs: they accept a link of ours, and write first.
        let link = laptop.create_invite().await.unwrap();
        let with_us = peer.accept_invite(&link).await.unwrap();
        send(&mut peer, &with_us, "hello").await;
        sync_until(&mut laptop, &mut feed, "their first message", |c| c.contacts().len() > known && c.contacts().iter().any(|k| k.display_name == name && received(c, &k.id, "hello"))).await;
        let id = laptop.contacts().iter().find(|k| k.display_name == name).unwrap().id.clone();
        assert_eq!(laptop.expiry_timer(conversation(&id)).unwrap(), expected, "{name} accepted");
        // Ours: we accept a link of someone else.
        let mut other = new();
        let login = format!("{name}2");
        other.register(&login, "a peer long password", &login).await.unwrap();
        let link = other.create_invite().await.unwrap();
        let id = laptop.accept_invite(&link).await.unwrap();
        assert_eq!(laptop.expiry_timer(conversation(&id)).unwrap(), expected, "accepted from {login}");
    }
    feed.close().await;
    planes.cleanup().await;
}

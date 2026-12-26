//! Silent send with real clients through the real Poste. A text
//! sent silently still arrives, counts as unread and is notified, but the
//! notification says to make no sound. Only a text can be sent silently.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, received, sync_until, Options, Planes};
use qxp_core::client::ClientEvent;
use qxp_core::model::{ConversationId, DeviceSettings, Emoji, MessageId, OutgoingContent};
use qxp_core::CoreError;

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

/// `(message id, silent)` of every notification in `events`.
fn notified(events: Vec<ClientEvent>) -> Vec<(String, bool)> {
    events
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::Notify { message_id, silent, .. } => Some((message_id, silent)),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_text_is_notified_without_sound() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let to_b = ConversationId::from_text(&a.contact).unwrap();
    b.client.set_device_settings(DeviceSettings { notifications_enabled: true, ..DeviceSettings::default() }).unwrap();

    // Refused before anything is sent: only a text goes silently.
    let queued = a.client.pending_deposits();
    let reaction = OutgoingContent::Reaction { target: MessageId::from_bytes([1; 16]), emoji: Emoji::parse("👍").unwrap(), add: true };
    assert_eq!(a.client.send_silently(to_b, reaction).await, Err(CoreError::Invalid));
    assert_eq!(a.client.send_silently(ConversationId::from_bytes([0xee; 16]), say("lost")).await, Err(CoreError::NotFound));
    assert_eq!(a.client.pending_deposits(), queued);

    let quiet = a.client.send_silently(to_b, say("sleeping baby")).await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "b gets the silent text", |c| received(c, &b.contact, "sleeping baby")).await;
    assert_eq!(notified(b.client.drain_events()), [(quiet.to_text(), true)]);
    assert_eq!(b.client.unread_count(ConversationId::from_text(&b.contact).unwrap()), Ok(1), "silent, still unread");

    let loud = a.client.send(to_b, say("wake up")).await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "b gets the normal text", |c| received(c, &b.contact, "wake up")).await;
    assert_eq!(notified(b.client.drain_events()), [(loud.to_text(), false)]);

    // Our own copy keeps the mark.
    let own = a.client.message_page(to_b, None, 10).unwrap();
    assert!(own.iter().find(|m| m.id == quiet).unwrap().extras.flags.silent);
    assert!(!own.iter().find(|m| m.id == loud).unwrap().extras.flags.silent);
    planes.cleanup().await;
}

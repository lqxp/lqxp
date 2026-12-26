//! Notifications while the app is open (NOT) on the real planes: the core
//! decides what a notification shows, "New message" unless the
//! conversation opts in, never more in the Maximum profile; nothing while
//! muted, in do-not-disturb, switched off or not allowed on the device;
//! one notification per conversation for a burst, with the unread count.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, received, send, sync_until, Planes};
use qxp_core::client::Client;
use qxp_core::model::{
    ClientEvent, ConversationId, ConversationSettings, DeviceSettings, NotificationContent, NotifyContent, NotifyDetail,
    PrivacyProfile, Settings, UnreadCount,
};

const FAR: u64 = u64::MAX / 2;

fn notifications(client: &mut Client) -> Vec<(ConversationId, u32, NotificationContent)> {
    client
        .take_events()
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::Notification { conversation, unread, content, .. } => Some((conversation, unread, content)),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notifications_show_only_what_the_user_allowed() {
    let planes = Planes::start(common::Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let cb = ConversationId::from_text(&b.contact).unwrap();
    sync_until(&mut b.client, &mut b.feed, "b knows alice's name", |c| c.contacts()[0].display_name == "Alice").await;
    b.client.take_events();

    // Not allowed on the device yet (the default): the message shows,
    // nothing to notify.
    send(&mut a.client, &a.contact, "before any permission").await;
    sync_until(&mut b.client, &mut b.feed, "b has it", |c| received(c, &b.contact, "before any permission")).await;
    assert_eq!(notifications(&mut b.client), []);
    let last = b.client.messages(&b.contact).last().unwrap().id;
    b.client.mark_read(cb, last).unwrap();
    assert_eq!(b.client.unread_counts(), [UnreadCount { conversation: cb, unread: 0 }]);

    // Allowed: "New message" only. Neither the name nor any word of the
    // text is in any event the page receives.
    let allowed = DeviceSettings { notifications_enabled: true, ..DeviceSettings::default() };
    b.client.set_device_settings(allowed).unwrap();
    send(&mut a.client, &a.contact, "the meeting moves to the harbour").await;
    sync_until(&mut b.client, &mut b.feed, "b has the secret", |c| received(c, &b.contact, "the meeting moves to the harbour")).await;
    let events = b.client.take_events();
    let json = serde_json::to_string(&events).unwrap();
    assert!(!json.contains("harbour") && !json.contains("Alice"), "{json}");
    let notified: Vec<_> = events.iter().filter(|e| matches!(e, ClientEvent::Notification { .. })).collect();
    assert_eq!(notified.len(), 1);
    assert!(matches!(notified[0], ClientEvent::Notification { conversation, unread: 1, content: NotificationContent::NewMessage, .. } if *conversation == cb));

    // The conversation opts in to the name, then to the text.
    let sender = ConversationSettings { notify_detail: NotifyDetail::Sender, ..ConversationSettings::default() };
    b.client.set_conversation_settings(cb, sender).unwrap();
    send(&mut a.client, &a.contact, "second").await;
    sync_until(&mut b.client, &mut b.feed, "b has the second", |c| received(c, &b.contact, "second")).await;
    assert_eq!(notifications(&mut b.client), [(cb, 2, NotificationContent::Sender { name: "Alice".into() })]);
    let text = ConversationSettings { notify_detail: NotifyDetail::SenderAndText, ..ConversationSettings::default() };
    b.client.set_conversation_settings(cb, text).unwrap();
    send(&mut a.client, &a.contact, "first line\nsecond line").await;
    sync_until(&mut b.client, &mut b.feed, "b has the two lines", |c| received(c, &b.contact, "first line\nsecond line")).await;
    let shown = NotificationContent::SenderAndText { name: "Alice".into(), text: "first line".into() };
    assert_eq!(notifications(&mut b.client), [(cb, 3, shown)]);

    // The Maximum profile shows "New message" whatever the conversation
    // chose (its notifications are off until switched on).
    let mut maximum = Settings::of_profile(PrivacyProfile::Maximum);
    assert_eq!(maximum.notify, NotifyContent::Off);
    maximum.notify = NotifyContent::NewMessageOnly;
    b.client.set_settings(maximum);
    send(&mut a.client, &a.contact, "under maximum").await;
    sync_until(&mut b.client, &mut b.feed, "b has it under maximum", |c| received(c, &b.contact, "under maximum")).await;
    assert_eq!(notifications(&mut b.client), [(cb, 4, NotificationContent::NewMessage)]);
    b.client.set_settings(Settings::default());

    // Muted, in do-not-disturb, notifications off in the settings, not
    // allowed on the device: the message shows and counts, nothing else.
    let muted = ConversationSettings { muted_until_ms: Some(FAR), ..text };
    let quiet = DeviceSettings { do_not_disturb_until_ms: Some(FAR), ..allowed };
    let silent = Settings { notify: NotifyContent::Off, ..Settings::default() };
    for (i, case) in ["muted", "do not disturb", "switched off", "not allowed"].into_iter().enumerate() {
        match case {
            "muted" => b.client.set_conversation_settings(cb, muted).unwrap(),
            "do not disturb" => b.client.set_device_settings(quiet).unwrap(),
            "switched off" => b.client.set_settings(silent),
            _ => b.client.set_device_settings(DeviceSettings::default()).unwrap(),
        }
        let body = format!("quiet {case}");
        send(&mut a.client, &a.contact, &body).await;
        sync_until(&mut b.client, &mut b.feed, &body, |c| received(c, &b.contact, &body)).await;
        assert_eq!(notifications(&mut b.client), [], "{case}");
        assert_eq!(b.client.unread_count(cb).unwrap(), 5 + u32::try_from(i).unwrap(), "{case}");
        // Back to notifying before the next case.
        b.client.set_conversation_settings(cb, text).unwrap();
        b.client.set_device_settings(allowed).unwrap();
        b.client.set_settings(Settings::default());
    }

    // An expired mute or do-not-disturb no longer silences; a burst gives
    // one notification for the conversation, the newest, with the count.
    b.client.set_conversation_settings(cb, ConversationSettings { muted_until_ms: Some(1), ..text }).unwrap();
    b.client.set_device_settings(DeviceSettings { do_not_disturb_until_ms: Some(1), ..allowed }).unwrap();
    for i in 1..=3 {
        send(&mut a.client, &a.contact, &format!("burst {i}")).await;
    }
    sync_until(&mut b.client, &mut b.feed, "b has the burst", |c| received(c, &b.contact, "burst 3")).await;
    let burst = notifications(&mut b.client);
    assert_eq!(burst.len(), 1, "{burst:?}");
    assert_eq!(burst[0].0, cb);
    assert_eq!(burst[0].1, 11);
    assert!(matches!(&burst[0].2, NotificationContent::SenderAndText { text, .. } if text.starts_with("burst ")));

    let newest = b.client.messages(&b.contact).last().unwrap().id;
    b.client.mark_read(cb, newest).unwrap();
    assert_eq!(b.client.unread_count(cb).unwrap(), 0);
    // A's own messages never count for A.
    assert_eq!(a.client.unread_counts().iter().map(|u| u.unread).sum::<u32>(), 0);

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

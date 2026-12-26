//! Notifications of groups between real clients through the real Poste:
//! one per message, with the group's name only where the conversation
//! opts in, under the same switches as a one-to-one conversation, and
//! none for what the user wrote on another device.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{sync_until, NativePlatform, Options, Planes};
use qxp_core::client::chat_flags::ChatFlags;
use qxp_core::client::feedconn::FeedConn;
use qxp_core::client::Client;
use qxp_core::model::{
    ClientEvent, ConversationId, ConversationSettings, DeviceSettings, GroupKind, MemberRef, NotificationContent, NotifyContent,
    NotifyDetail, OutgoingContent, PrivacyProfile, Profile, Settings, Status, StatusKind,
};
use qxp_core::CoreError;

const FAR: u64 = (1 << 53) - 1;
const ALLOWED: DeviceSettings = DeviceSettings { notifications_enabled: true, media_cache_mb: 500, do_not_disturb_until_ms: None };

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

async fn member(planes: &Planes, login: &str) -> (Client, FeedConn) {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    let feed = c.connect_feed().await.unwrap();
    (c, feed)
}

fn has(client: &Client, group: ConversationId, text: &str) -> bool {
    client.message_page(group, None, 200).is_ok_and(|page| page.iter().any(|m| m.text() == Some(text)))
}

fn say(body: &str, mentions: Vec<MemberRef>) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions, everyone: false }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_message_notifies_once_as_the_settings_allow() {
    let planes = Planes::start(Options { checkpoint_push_ms: 500, ..Options::default() }).await;
    let (mut alice, mut alice_feed) = member(&planes, "alice").await;
    let (mut bob, mut bob_feed) = member(&planes, "bob").await;
    let group = alice.create_group("Climbing", GroupKind::Community).unwrap();
    // Written before Bob is in: nothing tells him about it.
    alice.send(group, say("before bob", Vec::new())).await.unwrap();
    let kp = bob.group_key_package(&alice.group_id(group).unwrap(), "Bob").unwrap();
    alice.add_group_members(group, &[kp]).await.unwrap();
    let invitation = alice.group_invitations(group).unwrap().remove(0);
    bob.set_device_settings(ALLOWED).unwrap();
    bob.join_group(&invitation, "Climbing").await.unwrap();
    let me = bob.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member;
    sync_until(&mut alice, &mut alice_feed, "bob is in", |c| c.group_members(group).unwrap().len() == 2).await;
    assert_eq!(notifications(&mut bob), [], "joining");

    // "New message" and nothing else until the group opts in.
    alice.send(group, say("the rope is at the harbour", Vec::new())).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob has the first", |c| has(c, group, "the rope is at the harbour")).await;
    let events = bob.take_events();
    let json = serde_json::to_string(&events).unwrap();
    assert!(!json.contains("harbour") && !json.contains("Climbing"), "{json}");
    let notified: Vec<_> = events.iter().filter(|e| matches!(e, ClientEvent::Notification { .. })).collect();
    assert_eq!(notified.len(), 1, "{events:?}");
    assert!(matches!(notified[0], ClientEvent::Notification { conversation, content: NotificationContent::NewMessage, .. } if *conversation == group));
    let last = bob.message_page(group, None, 1).unwrap().last().unwrap().id;
    bob.mark_read(group, last).unwrap();

    // The group's name, then the start of the text, where it opts in.
    let named = ConversationSettings { notify_detail: NotifyDetail::Sender, ..ConversationSettings::default() };
    bob.set_conversation_settings(group, named).unwrap();
    assert_eq!(bob.conversation_settings(group).unwrap(), named);
    alice.send(group, say("second", Vec::new())).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob has the second", |c| has(c, group, "second")).await;
    assert_eq!(notifications(&mut bob), [(group, 1, NotificationContent::Sender { name: "Climbing".into() })]);
    let text = ConversationSettings { notify_detail: NotifyDetail::SenderAndText, ..named };
    bob.set_conversation_settings(group, text).unwrap();
    alice.send(group, say("third", Vec::new())).await.unwrap();
    sync_until(&mut bob, &mut bob_feed, "bob has the third", |c| has(c, group, "third")).await;
    assert_eq!(notifications(&mut bob), [(group, 2, NotificationContent::SenderAndText { name: "Climbing".into(), text: "third".into() })]);

    // Muted (a mention too), paused, "Do not disturb", switched off, not
    // allowed on the device: the message shows and counts, nothing else.
    let busy = Status { kind: StatusKind::DoNotDisturb, text: None, expires_at_ms: None };
    let plain = bob.profile();
    for (i, case) in ["muted", "paused", "busy", "switched off", "not allowed"].into_iter().enumerate() {
        match case {
            "muted" => bob.set_conversation_settings(group, ConversationSettings { muted_until_ms: Some(FAR), ..text }).unwrap(),
            "paused" => bob.set_device_settings(DeviceSettings { do_not_disturb_until_ms: Some(FAR), ..ALLOWED }).unwrap(),
            "busy" => bob.set_profile(Profile { status: Some(busy.clone()), ..plain.clone() }).unwrap(),
            "switched off" => bob.set_settings(Settings { notify: NotifyContent::Off, ..Settings::default() }),
            _ => bob.set_device_settings(DeviceSettings::default()).unwrap(),
        }
        alice.send(group, say(case, vec![me])).await.unwrap();
        sync_until(&mut bob, &mut bob_feed, case, |c| has(c, group, case)).await;
        assert_eq!(notifications(&mut bob), [], "{case}");
        assert_eq!(bob.unread_count(group).unwrap(), 3 + u32::try_from(i).unwrap(), "{case}");
        bob.set_conversation_settings(group, text).unwrap();
        bob.set_profile(plain.clone()).unwrap();
        if case == "busy" {
            assert_eq!(bob.device_settings(), ALLOWED, "the end of the status ends its pause");
        }
        bob.set_device_settings(ALLOWED).unwrap();
        bob.set_settings(Settings::default());
    }

    // An archived group comes back with a message, unless it is muted.
    let archived = ChatFlags { archived: true, ..ChatFlags::default() };
    for (body, muted_until_ms, stays) in [("archived, muted", Some(FAR), true), ("archived", None, false)] {
        bob.set_conversation_settings(group, ConversationSettings { muted_until_ms, ..text }).unwrap();
        bob.set_chat_flags(group, archived.clone()).unwrap();
        alice.send(group, say(body, Vec::new())).await.unwrap();
        sync_until(&mut bob, &mut bob_feed, body, |c| has(c, group, body)).await;
        assert_eq!(bob.chat_flags(group).unwrap().archived, stays, "{body}");
    }
    bob.take_events();

    // The Maximum profile never names the group; a burst is one
    // notification, and an expired mute silences nothing.
    bob.set_conversation_settings(group, ConversationSettings { muted_until_ms: Some(1), ..text }).unwrap();
    bob.set_settings(Settings { notify: NotifyContent::NewMessageOnly, ..Settings::of_profile(PrivacyProfile::Maximum) });
    for body in ["burst 1", "burst 2", "burst 3"] {
        alice.send(group, say(body, Vec::new())).await.unwrap();
    }
    sync_until(&mut bob, &mut bob_feed, "bob has the burst", |c| has(c, group, "burst 3")).await;
    assert_eq!(notifications(&mut bob), [(group, 12, NotificationContent::NewMessage)]);
    assert_eq!(notifications(&mut alice), [], "nobody is told of their own messages");

    // A conversation that is not held has no settings.
    let stranger = ConversationId::from_bytes([9; 16]);
    assert!(matches!(bob.set_conversation_settings(stranger, text), Err(CoreError::NotFound)));
    planes.cleanup().await;
}

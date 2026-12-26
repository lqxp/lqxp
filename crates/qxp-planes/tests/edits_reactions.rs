//! Edits by the author and reactions (EDT, REA) in one-to-one
//! conversations on the real planes: an edit reaches the peer in feed
//! order and keeps its history, a forged edit (valid MLS, wrong author or
//! target) and a reaction flood change nothing beyond their bounds, and
//! reactions toggle once per author and emoji.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, received, send, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::{Client, ClientEvent};
use qxp_core::content;
use qxp_core::model::{
    AppContent, ContentType, ConversationId, Edit, Emoji, MessageId, MessageRecord, MessageVersion, OutgoingContent,
    Reaction, ReactionCount,
};
use qxp_core::{proto, CoreError};

fn record(client: &Client, contact: &str, text: &str) -> MessageRecord {
    client.messages(contact).into_iter().find(|m| m.text() == Some(text)).unwrap_or_else(|| panic!("no {text:?}"))
}

fn by_id(client: &Client, contact: &str, id: MessageId) -> MessageRecord {
    client.messages(contact).into_iter().find(|m| m.id == id).unwrap()
}

fn conversation(contact: &str) -> ConversationId {
    ConversationId::from_text(contact).unwrap()
}

fn emoji(text: &str) -> Emoji {
    Emoji::parse(text).unwrap()
}

fn chips(client: &Client, contact: &str, id: MessageId) -> Vec<ReactionCount> {
    client.message_views(&[by_id(client, contact, id)]).remove(0).reactions
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_reach_the_peer_in_order_with_their_history() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    send(&mut a.client, &a.contact, "see you at 6").await;
    sync_until(&mut b.client, &mut b.feed, "b has it", |c| received(c, &b.contact, "see you at 6")).await;
    let id = record(&a.client, &a.contact, "see you at 6").id;

    let first = a.client.send(conversation(&a.contact), OutgoingContent::Edit { target: id, body: "see you at 7".into() }).await.unwrap();
    let second = a.client.edit_message(conversation(&a.contact), id, "see you at 7, at the station").await.unwrap();
    assert_ne!(first, second);
    assert_eq!(by_id(&a.client, &a.contact, id).text(), Some("see you at 7, at the station"), "shown at once");
    let _ = a.client.maintenance().await;
    b.client.drain_events();
    sync_until(&mut b.client, &mut b.feed, "b gets both edits", |c| by_id(c, &b.contact, id).edits.len() == 2).await;

    let expected = ["see you at 6", "see you at 7", "see you at 7, at the station"];
    for (client, contact) in [(&a.client, &a.contact), (&b.client, &b.contact)] {
        let versions: Vec<String> = client.edit_history(conversation(contact), id).unwrap().into_iter().map(|v: MessageVersion| v.body).collect();
        assert_eq!(versions, expected);
        let view = client.message_views(&[by_id(client, contact, id)]).remove(0);
        assert!(view.edited);
        assert!(matches!(view.content, AppContent::Text(ref t) if t.body == expected[2]));
    }
    let on_b = by_id(&b.client, &b.contact, id);
    assert_eq!(on_b.edits.iter().map(|e| e.id).collect::<Vec<_>>(), [first, second]);
    assert!(on_b.edits.windows(2).all(|w| w[0].seq < w[1].seq), "feed order");
    let start = on_b.committed_at_ms.unwrap();
    assert!(on_b.edits.iter().all(|e| e.committed_at_ms.unwrap() >= start));
    let changed = b.client.drain_events().into_iter().filter(|e| matches!(e, ClientEvent::MessageChanged { message_id, .. } if *message_id == id.to_text())).count();
    assert_eq!(changed, 2);

    // A's own edits take their feed position once the feed orders them.
    sync_until(&mut a.client, &mut a.feed, "a sees its edits ordered", |c| {
        by_id(c, &a.contact, id).edits.iter().all(|e| e.seq.is_some() && e.committed_at_ms.is_some())
    })
    .await;
    assert_eq!(a.client.diagnostics().drops.edit_window_closed, 0);
    assert_eq!(b.client.diagnostics().drops.rejected_not_author, 0);

    // Nobody edits the other's message through the API, and nothing is
    // queued for it.
    let pending = b.client.pending_deposits();
    assert_eq!(
        b.client.edit_message(conversation(&b.contact), id, "put words in her mouth").await.unwrap_err(),
        CoreError::NotEditable
    );
    assert_eq!(b.client.edit_message(conversation(&b.contact), MessageId::from_bytes([3; 16]), "x").await.unwrap_err(), CoreError::NotFound);
    assert_eq!(b.client.pending_deposits(), pending);

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_edits_and_reactions_change_nothing() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("carol", "carol long password", "Carol").await.unwrap();
    let mut c_feed = c.connect_feed().await.unwrap();
    let link = c.create_invite().await.unwrap();
    let a_with_c = a.client.accept_invite(&link).await.unwrap();
    sync_until(&mut c, &mut c_feed, "carol joins", |cl| !cl.contacts().is_empty()).await;

    send(&mut a.client, &a.contact, "for bob").await;
    send(&mut a.client, &a_with_c, "for carol").await;
    sync_until(&mut b.client, &mut b.feed, "bob has it", |cl| received(cl, &b.contact, "for bob")).await;
    let for_bob = record(&a.client, &a.contact, "for bob").id;
    let for_carol = record(&a.client, &a_with_c, "for carol").id;
    send(&mut b.client, &b.contact, "bob's own").await;
    sync_until(&mut a.client, &mut a.feed, "a has bob's", |cl| received(cl, &a.contact, "bob's own")).await;

    let edit = |target: MessageId, body: &str| content::edit_body(&Edit { target, body: body.into() });
    let raw_reaction = |target: MessageId, emoji: &str, add: bool| {
        proto::encode(&proto::ReactionBody { target: target.as_bytes().to_vec(), emoji: emoji.into(), add })
    };
    let (edit_code, reaction_code) = (ContentType::Edit.code(), ContentType::Reaction.code());
    // Valid MLS from Bob, each refused by A where the target is known:
    // an edit of A's message (not the author), of a message of A's
    // conversation with Carol (as if its id leaked), of a message never
    // sent; reactions to those two; an oversized emoji and free text as
    // a reaction (refused by the recognizer).
    b.client.send_content(&b.contact, edit_code, 1, edit(for_bob, "I never said that")).await.unwrap();
    b.client.send_content(&b.contact, edit_code, 1, edit(for_carol, "leaked")).await.unwrap();
    b.client.send_content(&b.contact, edit_code, 1, edit(MessageId::from_bytes([0x55; 16]), "ghost")).await.unwrap();
    b.client.send_content(&b.contact, reaction_code, 1, raw_reaction(for_carol, "\u{1f44d}", true)).await.unwrap();
    b.client.send_content(&b.contact, reaction_code, 1, raw_reaction(MessageId::from_bytes([0x55; 16]), "\u{1f44d}", true)).await.unwrap();
    b.client.send_content(&b.contact, reaction_code, 1, raw_reaction(for_bob, &"\u{1f44d}".repeat(200), true)).await.unwrap();
    b.client.send_content(&b.contact, reaction_code, 1, raw_reaction(for_bob, "lol", true)).await.unwrap();
    // The same reaction twice changes A's view once.
    b.client.send_content(&b.contact, reaction_code, 1, raw_reaction(for_bob, "\u{1f44d}", true)).await.unwrap();
    b.client.send_content(&b.contact, reaction_code, 1, raw_reaction(for_bob, "\u{1f44d}", true)).await.unwrap();
    // An edit of Bob's own message is his to make.
    let bobs = record(&b.client, &b.contact, "bob's own").id;
    b.client.send_content(&b.contact, edit_code, 1, edit(bobs, "bob's own, edited")).await.unwrap();
    send(&mut b.client, &b.contact, "after the forgeries").await;
    sync_until(&mut a.client, &mut a.feed, "a hears bob", |cl| received(cl, &a.contact, "after the forgeries")).await;

    let drops = a.client.diagnostics().drops;
    assert_eq!(drops.rejected_not_author, 1);
    assert_eq!(drops.unknown_target, 4, "another conversation's message is unknown here");
    assert_eq!(drops.malformed, 2);
    assert_eq!((drops.edit_window_closed, drops.over_limit, drops.mls_refused), (0, 0, 0));
    assert_eq!(drops.duplicates, 1);
    let mine = by_id(&a.client, &a.contact, for_bob);
    assert_eq!(mine.text(), Some("for bob"));
    assert!(mine.edits.is_empty());
    assert_eq!(chips(&a.client, &a.contact, for_bob), [ReactionCount { emoji: emoji("\u{1f44d}"), count: 1, mine: false }]);
    let carols = by_id(&a.client, &a_with_c, for_carol);
    assert!(carols.edits.is_empty() && carols.reactions.is_empty());
    assert_eq!(by_id(&a.client, &a.contact, bobs).text(), Some("bob's own, edited"));

    a.feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reactions_toggle_and_a_flood_stays_bounded() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    send(&mut a.client, &a.contact, "lunch?").await;
    sync_until(&mut b.client, &mut b.feed, "b has it", |c| received(c, &b.contact, "lunch?")).await;
    let id = record(&a.client, &a.contact, "lunch?").id;
    let (thumbs, heart) = (emoji("\u{1f44d}"), emoji("\u{2764}\u{fe0f}"));

    assert!(b.client.toggle_reaction(conversation(&b.contact), id, thumbs.clone()).await.unwrap());
    let _ = b.client.maintenance().await;
    assert!(a.client.toggle_reaction(conversation(&a.contact), id, thumbs.clone()).await.unwrap());
    a.client.react(conversation(&a.contact), Reaction { target: id, emoji: heart.clone(), add: true }).await.unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "b sees a's reactions", |c| by_id(c, &b.contact, id).reactions.len() == 3).await;
    sync_until(&mut a.client, &mut a.feed, "a sees b's reaction", |c| by_id(c, &a.contact, id).reactions.len() == 3).await;
    assert_eq!(
        chips(&a.client, &a.contact, id),
        [ReactionCount { emoji: thumbs.clone(), count: 2, mine: true }, ReactionCount { emoji: heart.clone(), count: 1, mine: true }]
    );
    assert_eq!(
        chips(&b.client, &b.contact, id),
        [ReactionCount { emoji: thumbs.clone(), count: 2, mine: true }, ReactionCount { emoji: heart.clone(), count: 1, mine: false }]
    );

    // Toggling again removes ours only, on both sides.
    assert!(!b.client.toggle_reaction(conversation(&b.contact), id, thumbs.clone()).await.unwrap());
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "a sees the removal", |c| by_id(c, &a.contact, id).reactions.len() == 2).await;
    assert_eq!(
        chips(&a.client, &a.contact, id),
        [ReactionCount { emoji: thumbs.clone(), count: 1, mine: true }, ReactionCount { emoji: heart.clone(), count: 1, mine: true }]
    );

    // Bob floods 70 distinct emoji: A keeps the 64 distinct the message
    // may carry, counts the rest, and Bob's own view stops where A's does.
    let flood: Vec<&str> = Emoji::listed().iter().copied().filter(|e| *e != thumbs.as_str() && *e != heart.as_str()).take(70).collect();
    let mut refused_locally = 0;
    for e in &flood {
        match b.client.react(conversation(&b.contact), Reaction { target: id, emoji: emoji(e), add: true }).await {
            Ok(_) => {}
            Err(CoreError::TooLarge) => refused_locally += 1,
            Err(other) => panic!("{other:?}"),
        }
    }
    // Two distinct emoji were already there: 62 more fit.
    assert_eq!(refused_locally, 8);
    let reaction_code = ContentType::Reaction.code();
    for e in &flood[62..] {
        let body = content::reaction_body(&Reaction { target: id, emoji: emoji(e), add: true });
        b.client.send_content(&b.contact, reaction_code, 1, body).await.unwrap();
    }
    send(&mut b.client, &b.contact, "done reacting").await;
    // Bob's wallet holds a few tokens: his maintenance refills it while
    // the 71 deposits leave in order.
    sync_until(&mut b.client, &mut b.feed, "b's deposits are in the feed", |c| c.pending_deposits() == 0).await;
    sync_until(&mut a.client, &mut a.feed, "a gets the flood", |c| received(c, &a.contact, "done reacting")).await;
    let on_a = by_id(&a.client, &a.contact, id);
    let distinct: std::collections::BTreeSet<&Emoji> = on_a.reactions.iter().map(|r| &r.emoji).collect();
    assert_eq!(distinct.len(), 64);
    assert_eq!(a.client.diagnostics().drops.over_limit, 8);
    assert_eq!(by_id(&b.client, &b.contact, id).reactions.len(), on_a.reactions.len());

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

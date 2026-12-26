//! Replies and threads in one-to-one conversations (RPL) on the real
//! planes: a reply carries only the id of the message it answers, the
//! quote comes from the receiver's own copy, and a reply that names a
//! message of another conversation, a message never sent or the wrong
//! thread borrows nothing.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, received, send, sync_until, NativePlatform, Options, Planes};
use qxp_core::client::Client;
use qxp_core::content::{self, MAX_TEXT_BYTES};
use qxp_core::model::{
    Author, ContentType, ConversationId, MessageId, MessageRecord, OutgoingContent, Quote, Text, TextFormat,
    QUOTE_SNIPPET_CHARS,
};
use qxp_core::{proto, CoreError};

fn id_of(client: &Client, contact: &str, text: &str) -> MessageId {
    client.messages(contact).iter().find(|m| m.text() == Some(text)).unwrap_or_else(|| panic!("no {text:?}")).id
}

fn record(client: &Client, contact: &str, text: &str) -> MessageRecord {
    client.messages(contact).into_iter().find(|m| m.text() == Some(text)).unwrap()
}

fn quote_of(client: &Client, contact: &str, text: &str) -> Option<Quote> {
    client.message_views(&[record(client, contact, text)]).remove(0).quote
}

fn conversation(contact: &str) -> ConversationId {
    ConversationId::from_text(contact).unwrap()
}

/// A text body of schema 2 as any client could write it.
fn text_body(body: &str, reply_to: Option<MessageId>, thread_root: Option<MessageId>) -> Vec<u8> {
    content::text_body(&Text { body: body.into(), format: TextFormat::Plain, reply_to, thread_root, mentions: Vec::new(), everyone: false, flags: Default::default() })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_quote_the_original_and_build_a_thread() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let long = format!("{}\nsecond line", "é".repeat(QUOTE_SNIPPET_CHARS + 10));
    send(&mut a.client, &a.contact, "root question").await;
    send(&mut a.client, &a.contact, &long).await;
    sync_until(&mut b.client, &mut b.feed, "b has the root", |c| received(c, &b.contact, &long)).await;

    let root = id_of(&b.client, &b.contact, "root question");
    let first = b.client.send(conversation(&b.contact), OutgoingContent::Text { body: "first answer".into(), format: Default::default(), reply_to: Some(root), mentions: Vec::new(), everyone: false }).await.unwrap();
    let long_id = id_of(&b.client, &b.contact, &long);
    b.client.send_reply(&b.contact, "about the long one", Some(long_id)).await.unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "a gets the answers", |c| received(c, &a.contact, "about the long one")).await;

    // A answers the answer: the reply stays in the root's thread.
    a.client.send_reply(&a.contact, "second answer", Some(first)).await.unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "b gets the second answer", |c| received(c, &b.contact, "second answer")).await;
    b.client.send_reply(&b.contact, "third answer", Some(root)).await.unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "a gets the third answer", |c| received(c, &a.contact, "third answer")).await;

    for (client, contact) in [(&a.client, &a.contact), (&b.client, &b.contact)] {
        let thread = client.thread(conversation(contact), root).unwrap();
        let texts: Vec<&str> = thread.iter().map(|m| m.text().unwrap()).collect();
        assert_eq!(texts, ["root question", "first answer", "second answer", "third answer"]);
        let second = record(client, contact, "second answer");
        assert_eq!((second.reply_to(), second.thread()), (Some(first), root));
    }
    for (client, contact) in [(&a.client, &a.contact), (&b.client, &b.contact)] {
        let root_record = record(client, contact, "root question");
        let page = client.message_page(conversation(contact), None, 200).unwrap();
        let views = client.message_views(&page);
        assert_eq!(views.iter().find(|m| m.id == root_record.id).unwrap().thread_replies, 3);
        assert_eq!(views.iter().find(|m| m.id == id_of(client, contact, &long)).unwrap().thread_replies, 1, "another root counts its own reply");
        for text in ["first answer", "second answer", "third answer"] {
            assert_eq!(views.iter().find(|m| m.id == id_of(client, contact, text)).unwrap().thread_replies, 0, "a reply is not a thread root");
        }
        assert_eq!(client.message_views(&[root_record])[0].thread_replies, 3, "a root alone still counts its replies");
    }
    let a_root = id_of(&a.client, &a.contact, "root question");
    assert_eq!(a_root, root, "both sides know a message by the same id");
    assert_eq!(
        quote_of(&a.client, &a.contact, "first answer"),
        Some(Quote::Text { id: root, author: Author::Me, snippet: "root question".into(), truncated: false })
    );
    assert_eq!(
        quote_of(&b.client, &b.contact, "second answer"),
        Some(Quote::Text { id: first, author: Author::Me, snippet: "first answer".into(), truncated: false })
    );
    let alice_seen_by_b = record(&b.client, &b.contact, "root question").author;
    assert!(matches!(alice_seen_by_b, Author::Peer { .. }));
    assert_eq!(
        quote_of(&b.client, &b.contact, "third answer"),
        Some(Quote::Text { id: root, author: alice_seen_by_b, snippet: "root question".into(), truncated: false })
    );
    // The snippet is the first line, cut to its bound.
    match quote_of(&a.client, &a.contact, "about the long one") {
        Some(Quote::Text { id, author, snippet, truncated }) => {
            assert_eq!((id, author), (long_id, Author::Me));
            assert_eq!(snippet, "é".repeat(QUOTE_SNIPPET_CHARS));
            assert!(truncated);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(quote_of(&a.client, &a.contact, "root question"), None);

    // A reply to a message this conversation does not have is refused
    // before anything is sent.
    let pending = a.client.pending_deposits();
    let unknown = MessageId::from_bytes([0x5a; 16]);
    assert_eq!(a.client.send_reply(&a.contact, "to nothing", Some(unknown)).await.unwrap_err(), CoreError::NotFound);
    assert_eq!(a.client.pending_deposits(), pending);
    assert!(a.client.messages(&a.contact).iter().all(|m| m.text() != Some("to nothing")));
    assert_eq!(a.client.thread(ConversationId::from_bytes([1; 16]), root).unwrap_err(), CoreError::NotFound);
    assert_eq!(a.client.diagnostics().drops.malformed, 0);

    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_and_foreign_replies_borrow_no_text() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair(&planes).await;
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("carol", "carol long password", "Carol").await.unwrap();
    let mut c_feed = c.connect_feed().await.unwrap();
    let link = c.create_invite().await.unwrap();
    let a_with_c = a.client.accept_invite(&link).await.unwrap();
    sync_until(&mut c, &mut c_feed, "carol joins", |cl| !cl.contacts().is_empty()).await;
    let c_contact = c.contacts()[0].id.clone();

    send(&mut a.client, &a.contact, "secret for bob").await;
    sync_until(&mut b.client, &mut b.feed, "bob has it", |cl| received(cl, &b.contact, "secret for bob")).await;
    let secret = id_of(&a.client, &a.contact, "secret for bob");
    let text = ContentType::Text.code();

    // Carol names the id of a message of A's conversation with Bob (as if
    // it leaked to her): A shows her reply with an unavailable quote and
    // keeps it out of that thread.
    c.send_content(&c_contact, text, 1, text_body("what secret?", Some(secret), Some(secret))).await.unwrap();
    send(&mut c, &c_contact, "carol done").await;
    sync_until(&mut a.client, &mut a.feed, "a hears carol", |cl| received(cl, &a_with_c, "carol done")).await;
    assert_eq!(quote_of(&a.client, &a_with_c, "what secret?"), Some(Quote::Unavailable { id: secret }));
    let bob_thread = a.client.thread(conversation(&a.contact), secret).unwrap();
    assert_eq!(bob_thread.iter().map(|m| m.text().unwrap()).collect::<Vec<_>>(), ["secret for bob"]);
    let carol_thread = a.client.thread(conversation(&a_with_c), secret).unwrap();
    assert_eq!(carol_thread.iter().map(|m| m.text().unwrap()).collect::<Vec<_>>(), ["what secret?"]);

    // Bob answers a message that never existed: shown, quote unavailable.
    let never = MessageId::from_bytes([0x77; 16]);
    b.client.send_content(&b.contact, text, 1, text_body("re: nothing", Some(never), Some(never))).await.unwrap();
    // Refused whole, never shown: a reply placed in another thread than
    // its target's, a text past the bound, a reference that is not a
    // message id, an oversized reference.
    let other_root = MessageId::from_bytes([0x78; 16]);
    b.client.send_content(&b.contact, text, 1, text_body("wrong thread", Some(secret), Some(other_root))).await.unwrap();
    let too_long = "q".repeat(MAX_TEXT_BYTES + 1);
    b.client.send_content(&b.contact, text, 1, text_body(&too_long, Some(secret), Some(secret))).await.unwrap();
    let short_ref = proto::encode(&proto::TextBody { body: "short id".into(), reply_to: vec![1; 15], ..Default::default() });
    b.client.send_content(&b.contact, text, 1, short_ref).await.unwrap();
    let huge_ref = proto::encode(&proto::TextBody { body: "huge id".into(), reply_to: vec![1; 900], ..Default::default() });
    b.client.send_content(&b.contact, text, 1, huge_ref).await.unwrap();
    send(&mut b.client, &b.contact, "after the forgeries").await;
    sync_until(&mut a.client, &mut a.feed, "a hears bob", |cl| received(cl, &a.contact, "after the forgeries")).await;

    let drops = a.client.diagnostics().drops;
    assert_eq!((drops.malformed, drops.unsupported, drops.mls_refused), (4, 0, 0));
    let from_bob: Vec<String> = a
        .client
        .messages(&a.contact)
        .iter()
        .filter(|m| !m.from_me())
        .map(|m| m.text().unwrap().to_owned())
        .collect();
    assert_eq!(from_bob, ["re: nothing", "after the forgeries"]);
    assert_eq!(quote_of(&a.client, &a.contact, "re: nothing"), Some(Quote::Unavailable { id: never }));
    assert!(a.client.messages(&a_with_c).iter().all(|m| m.text() != Some("secret for bob")));

    a.feed.close().await;
    b.feed.close().await;
    c_feed.close().await;
    planes.cleanup().await;
}

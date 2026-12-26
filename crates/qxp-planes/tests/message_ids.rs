//! What names a message with real clients through the real Poste:
//! a member who copies the id another sent takes nothing from that
//! message, in the same group, in another group or in a one-to-one
//! conversation; every change reaches the message it names when two
//! authors sent one id; and every device of every member gives a message
//! the same name.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair_of, received, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::client::feedconn::FeedStatus;
use qxp_core::client::state::ContactState;
use qxp_core::client::{Client, ClientConfig};
use qxp_core::household::enrol::Payload;
use qxp_core::model::{
    AppContent, ConversationId, Delete, Edit, Emoji, GroupKind, MessageId, MessageRecord, MessageState, OutgoingContent,
    PollCreate, Reaction, SentId, StoredContent, Text,
};
use qxp_core::CoreError;

/// The id two authors send.
const COPIED: SentId = SentId::from_bytes([0x5a; 16]);

fn config(planes: &Planes) -> ClientConfig {
    let mut config = planes.client_config();
    config.receipt_delay_ms = Some((0, 1));
    config
}

fn say(body: &str) -> OutgoingContent {
    answer(body, None)
}

fn answer(body: &str, reply_to: Option<MessageId>) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to, mentions: Vec::new(), everyone: false }
}

fn direct(contact: &str) -> ConversationId {
    ConversationId::from_text(contact).unwrap()
}

fn page(client: &Client, conversation: ConversationId) -> Vec<MessageRecord> {
    client.message_page(conversation, None, 200).unwrap_or_default()
}

fn has(client: &Client, conversation: ConversationId, text: &str) -> bool {
    page(client, conversation).iter().any(|m| m.text() == Some(text))
}

/// The one message with this text.
fn named(client: &Client, conversation: ConversationId, text: &str) -> MessageRecord {
    let mut found: Vec<_> = page(client, conversation).into_iter().filter(|m| m.text() == Some(text)).collect();
    assert_eq!(found.len(), 1, "{text:?}");
    found.remove(0)
}

fn by_id(client: &Client, conversation: ConversationId, id: MessageId) -> MessageRecord {
    page(client, conversation).into_iter().find(|m| m.id == id).unwrap()
}

/// `body` sent under the copied id.
async fn copy(peer: &mut Peer, conversation: ConversationId, body: &str) -> MessageId {
    peer.client.send_next_under(COPIED);
    let id = peer.client.send(conversation, say(body)).await.unwrap();
    let _ = peer.client.maintenance().await;
    id
}

/// Every peer reads its feed until `done` holds for it.
async fn everyone(peers: &mut [&mut Peer], what: &str, done: impl Fn(&Client) -> bool) {
    for p in peers {
        sync_until(&mut p.client, &mut p.feed, what, &done).await;
    }
}

/// Every peer works and reads in turn until `done` holds, for a minute at
/// most: a receipt leaves only when its sender's background work runs.
async fn together(peers: &mut [&mut Peer], what: &str, done: impl Fn(&[&mut Peer]) -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !done(peers) {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for: {what}");
        for p in peers.iter_mut() {
            let _ = p.client.maintenance().await;
            if p.client.sync_feed(&mut p.feed, 100).await.unwrap() == FeedStatus::Reconnect {
                p.feed = p.client.connect_feed().await.unwrap();
            }
        }
    }
}

fn seen(client: &Client, conversation: ConversationId, id: MessageId) -> bool {
    matches!(client.message_views(&[by_id(client, conversation, id)])[0].status, MessageState::Delivered | MessageState::Read)
}

/// `peer` writes `marker`: whoever reads it has read all that came before.
async fn mark(peer: &mut Peer, conversation: ConversationId, marker: &str) {
    peer.client.send(conversation, say(marker)).await.unwrap();
    let _ = peer.client.maintenance().await;
}

/// Alice, Bob and Carol: Alice is a contact of the two others.
async fn three(planes: &Planes) -> (Peer, Peer, Peer, String) {
    let (mut a, b) = pair_of(config(planes), NativePlatform::boxed(), config(planes), NativePlatform::boxed()).await;
    let mut carol = Client::new(config(planes), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut feed = carol.connect_feed().await.unwrap();
    let link = a.client.create_invite().await.unwrap();
    let contact = carol.accept_invite(&link).await.unwrap();
    sync_until(&mut a.client, &mut a.feed, "carol joins", |c| c.contacts().len() == 2).await;
    sync_until(&mut carol, &mut feed, "carol active", |c| c.contacts()[0].state == ContactState::Active).await;
    let to_carol = a.client.contacts().iter().map(|c| c.id.clone()).find(|id| *id != a.contact).unwrap();
    (a, b, Peer { client: carol, feed, contact }, to_carol)
}

async fn group_of(owner: &mut Peer, members: &mut [&mut Peer], name: &str) -> ConversationId {
    let group = owner.client.create_group(name, GroupKind::Classic).unwrap();
    let id = owner.client.group_id(group).unwrap();
    let kps: Vec<_> = members.iter_mut().map(|m| m.client.group_key_package(&id, "").unwrap()).collect();
    owner.client.add_group_members(group, &kps).await.unwrap();
    let invitations = owner.client.group_invitations(group).unwrap();
    for (m, invitation) in members.iter_mut().zip(&invitations) {
        assert_eq!(m.client.join_group(invitation, name).await.unwrap(), group);
    }
    group
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copied_id_hides_and_changes_nothing() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b, mut c, to_carol) = three(&planes).await;
    let (a_b, a_c) = (direct(&a.contact), direct(&to_carol));
    let club = group_of(&mut a, &mut [&mut b, &mut c], "Club").await;
    let other = group_of(&mut a, &mut [&mut c], "Other").await;

    // Carol copies the id of Bob's message everywhere she can write to
    // Alice, before Alice has read Bob's in the last case.
    let from_bob = copy(&mut b, club, "bob in the club").await;
    sync_until(&mut c.client, &mut c.feed, "carol reads bob", |k| has(k, club, "bob in the club")).await;
    let in_club = copy(&mut c, club, "carol in the club").await;
    let in_other = copy(&mut c, other, "carol in the other group").await;
    let in_private = { let to = direct(&c.contact); copy(&mut c, to, "carol in private").await };
    let bob_private = { let to = direct(&b.contact); copy(&mut b, to, "bob in private").await };
    sync_until(&mut a.client, &mut a.feed, "alice reads all", |k| {
        has(k, club, "bob in the club") && has(k, club, "carol in the club") && has(k, other, "carol in the other group")
            && has(k, a_c, "carol in private") && has(k, a_b, "bob in private")
    })
    .await;
    sync_until(&mut b.client, &mut b.feed, "bob reads carol", |k| has(k, club, "carol in the club")).await;

    // One name each, the same on both ends.
    let ids = [from_bob, in_club, in_other, in_private, bob_private];
    let on_alice = [
        named(&a.client, club, "bob in the club"),
        named(&a.client, club, "carol in the club"),
        named(&a.client, other, "carol in the other group"),
        named(&a.client, a_c, "carol in private"),
        named(&a.client, a_b, "bob in private"),
    ];
    assert_eq!(on_alice.map(|m| m.id), ids);
    assert_eq!(named(&b.client, club, "carol in the club").id, in_club);
    assert_eq!(named(&c.client, club, "bob in the club").id, from_bob);
    assert_eq!(ids.iter().collect::<std::collections::HashSet<_>>().len(), 5, "{ids:?}");
    assert_eq!(a.client.diagnostics().drops.duplicates, 0);

    // Carol's modified client names Bob's message in what only its author
    // may do, in its group and from the other conversations.
    let forged = [
        AppContent::Edit(Edit { target: from_bob, body: "forged".into() }),
        AppContent::Delete(Delete { targets: vec![from_bob] }),
    ];
    for change in &forged {
        c.client.send_group_raw(club, change).await.unwrap();
        c.client.send_group_raw(other, change).await.unwrap();
        let to = direct(&c.contact);
        c.client.send_app_content(to, change).await.unwrap();
    }
    // Her own message with the same id sent goes, his stays.
    c.client.send(club, OutgoingContent::Delete { targets: vec![in_club] }).await.unwrap();
    let to = direct(&c.contact);
    for place in [club, other, to] {
        mark(&mut c, place, "done").await;
    }
    sync_until(&mut a.client, &mut a.feed, "alice reads the changes", |k| has(k, club, "done") && has(k, other, "done") && has(k, a_c, "done")).await;
    sync_until(&mut b.client, &mut b.feed, "bob reads the changes", |k| has(k, club, "done")).await;
    for k in [&a.client, &b.client] {
        let kept = by_id(k, club, from_bob);
        assert_eq!((kept.text(), kept.edits.len()), (Some("bob in the club"), 0));
        assert_eq!(by_id(k, club, in_club).content, StoredContent::Deleted);
    }
    assert!(has(&a.client, other, "carol in the other group") && has(&a.client, a_c, "carol in private"));

    // The same author sending one id twice in one conversation is still
    // refused the second time.
    let AppContent::Text(twice) = by_id(&c.client, club, from_bob).content.to_app(from_bob) else { panic!("a text") };
    c.client.send_next_under(COPIED);
    c.client.send_group_raw(club, &AppContent::Text(Text { body: "again under the same id".into(), ..twice })).await.unwrap();
    mark(&mut c, club, "really done").await;
    sync_until(&mut a.client, &mut a.feed, "alice reads past it", |k| has(k, club, "really done")).await;
    assert!(!has(&a.client, club, "again under the same id"));
    assert_eq!(a.client.diagnostics().drops.duplicates, 1);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_change_reaches_the_message_it_names() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b, mut c, _) = three(&planes).await;
    let club = group_of(&mut a, &mut [&mut b, &mut c], "Club").await;
    let (alice, bob) = (copy(&mut a, club, "from alice").await, copy(&mut b, club, "from bob").await);
    assert_ne!(alice, bob);
    everyone(&mut [&mut a, &mut b, &mut c], "both messages", |k| has(k, club, "from alice") && has(k, club, "from bob")).await;

    // Receipts: Carol has read up to Bob's, the later one.
    c.client.mark_read(club, bob).unwrap();
    together(&mut [&mut a, &mut b, &mut c], "both delivered", |ps| {
        seen(&ps[0].client, club, alice) && seen(&ps[1].client, club, bob)
    })
    .await;

    let thumb = Emoji::parse("\u{1f44d}").unwrap();
    a.client.edit_message(club, alice, "alice, edited").await.unwrap();
    a.client.pin_message(club, bob).await.unwrap();
    c.client.react(club, Reaction { target: bob, emoji: thumb, add: true }).await.unwrap();
    c.client.send(club, answer("to alice", Some(alice))).await.unwrap();
    c.client.send(club, answer("to bob", Some(bob))).await.unwrap();
    mark(&mut a, club, "alice done").await;
    mark(&mut c, club, "carol done").await;
    everyone(&mut [&mut a, &mut b, &mut c], "all changes", |k| has(k, club, "alice done") && has(k, club, "carol done")).await;
    for k in [&a.client, &b.client, &c.client] {
        let (from_alice, from_bob) = (by_id(k, club, alice), by_id(k, club, bob));
        assert_eq!((from_alice.text(), from_bob.text()), (Some("alice, edited"), Some("from bob")));
        assert_eq!((from_alice.reactions.len(), from_bob.reactions.len()), (0, 1));
        assert_eq!(k.pinned_messages(club).unwrap().iter().map(|m| m.id).collect::<Vec<_>>(), [bob]);
        for (text, target) in [("to alice", alice), ("to bob", bob)] {
            let AppContent::Text(t) = named(k, club, text).content.to_app(alice) else { panic!("a text") };
            assert_eq!(t.reply_to, Some(target));
        }
    }

    // Two polls under one id: a vote and a close change one of them.
    let draft = |q: &str| PollCreate { question: q.into(), options: vec!["yes".into(), "no".into()], multi: false, closes_at_day: None };
    a.client.send_next_under(SentId::from_bytes([0x77; 16]));
    let alice_poll = a.client.create_poll(club, draft("alice asks")).await.unwrap();
    b.client.send_next_under(SentId::from_bytes([0x77; 16]));
    let bob_poll = b.client.create_poll(club, draft("bob asks")).await.unwrap();
    everyone(&mut [&mut a, &mut b, &mut c], "both polls", |k| k.poll_view(club, alice_poll).is_ok() && k.poll_view(club, bob_poll).is_ok()).await;
    c.client.vote_poll(club, bob_poll, 0b01).await.unwrap();
    everyone(&mut [&mut a, &mut b], "the vote", |k| k.poll_view(club, bob_poll).unwrap().voters == 1).await;
    b.client.close_poll(club, bob_poll).await.unwrap();
    everyone(&mut [&mut a, &mut c], "the close", |k| k.poll_view(club, bob_poll).unwrap().closed).await;
    for k in [&a.client, &b.client, &c.client] {
        let untouched = k.poll_view(club, alice_poll).unwrap();
        assert_eq!((untouched.voters, untouched.closed, untouched.question.as_str()), (0, false, "alice asks"));
    }

    b.client.send(club, OutgoingContent::Delete { targets: vec![bob] }).await.unwrap();
    everyone(&mut [&mut a, &mut c], "the delete", |k| by_id(k, club, bob).content == StoredContent::Deleted).await;
    assert_eq!(by_id(&a.client, club, alice).text(), Some("alice, edited"));
    assert_eq!(by_id(&c.client, club, alice).text(), Some("alice, edited"));

    // The same in a one-to-one conversation, the two sides being the authors.
    let (a_b, b_a) = (direct(&a.contact), direct(&b.contact));
    let (ours, theirs) = (copy(&mut a, a_b, "alice, privately").await, copy(&mut b, b_a, "bob, privately").await);
    assert_ne!(ours, theirs);
    sync_until(&mut a.client, &mut a.feed, "bob's", |k| has(k, a_b, "bob, privately")).await;
    sync_until(&mut b.client, &mut b.feed, "alice's", |k| has(k, b_a, "alice, privately")).await;
    a.client.edit_message(a_b, ours, "alice, edited").await.unwrap();
    a.client.pin_message(a_b, theirs).await.unwrap();
    a.client.send(a_b, answer("to bob", Some(theirs))).await.unwrap();
    let _ = a.client.maintenance().await;
    sync_until(&mut b.client, &mut b.feed, "alice's changes", |k| has(k, b_a, "to bob")).await;
    assert_eq!((by_id(&b.client, b_a, ours).text(), by_id(&b.client, b_a, theirs).text()), (Some("alice, edited"), Some("bob, privately")));
    assert_eq!(b.client.pinned_messages(b_a).unwrap().iter().map(|m| m.id).collect::<Vec<_>>(), [theirs]);
    b.client.mark_read(b_a, ours).unwrap();
    together(&mut [&mut a, &mut b], "read by bob", |ps| seen(&ps[0].client, a_b, ours)).await;
    b.client.send(b_a, OutgoingContent::Delete { targets: vec![theirs] }).await.unwrap();
    sync_until(&mut a.client, &mut a.feed, "bob's delete", |k| by_id(k, a_b, theirs).content == StoredContent::Deleted).await;
    assert_eq!(by_id(&a.client, a_b, ours).text(), Some("alice, edited"));
    planes.cleanup().await;
}

/// A contact key that rotates changes no name; two conversations with one
/// person, each invited by one of them, share none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_outlive_a_key_rotation_and_stay_in_their_conversation() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b) = pair_of(config(&planes), NativePlatform::boxed(), config(&planes), NativePlatform::boxed()).await;
    let (a_b, b_a) = (direct(&a.contact), direct(&b.contact));
    let before = copy(&mut a, a_b, "before the rotation").await;
    sync_until(&mut b.client, &mut b.feed, "bob reads", |k| has(k, b_a, "before the rotation")).await;
    let old_key = b.client.contacts()[0].peer_ik;
    a.client.rotate_contact_key(&a.contact).await.unwrap();
    sync_until(&mut a.client, &mut a.feed, "rotation merged", |k| k.diagnostics().kt.rotations == 1).await;
    sync_until(&mut b.client, &mut b.feed, "rotation read", |k| k.contacts()[0].peer_ik != old_key).await;

    // Under the new key the same id sent has the same name: Bob keeps the
    // first text, and what he pins is Alice's old message.
    let AppContent::Text(first) = by_id(&a.client, a_b, before).content.to_app(before) else { panic!("a text") };
    a.client.send_next_under(COPIED);
    let again = a.client.send_app_content(a_b, &AppContent::Text(Text { body: "after the rotation".into(), ..first })).await.unwrap();
    assert_eq!(again, before);
    mark(&mut a, a_b, "done").await;
    sync_until(&mut b.client, &mut b.feed, "bob reads past it", |k| has(k, b_a, "done")).await;
    assert_eq!(by_id(&b.client, b_a, before).text(), Some("before the rotation"));
    assert_eq!((has(&b.client, b_a, "after the rotation"), b.client.diagnostics().drops.duplicates), (false, 1));
    assert_eq!(named(&a.client, a_b, "done").id, named(&b.client, b_a, "done").id);
    b.client.pin_message(b_a, before).await.unwrap();
    let _ = b.client.maintenance().await;
    sync_until(&mut a.client, &mut a.feed, "bob's pin", |k| k.pinned_messages(a_b).unwrap().iter().any(|m| m.id == before)).await;

    // Bob invites Alice too: a second conversation, the sides exchanged.
    let link = b.client.create_invite().await.unwrap();
    let a_again = a.client.accept_invite(&link).await.unwrap();
    sync_until(&mut b.client, &mut b.feed, "alice joins", |k| k.contacts().len() == 2).await;
    sync_until(&mut a.client, &mut a.feed, "bob active", |k| {
        k.contacts().iter().any(|c| c.id == a_again && c.state == ContactState::Active)
    })
    .await;
    let b_again = b.client.contacts().iter().map(|c| c.id.clone()).find(|id| *id != b.contact).unwrap();
    let (a_new, b_new) = (direct(&a_again), direct(&b_again));
    let mut ids = Vec::new();
    for (place, alices, bobs) in [(0, a_b, b_a), (1, a_new, b_new)] {
        for (peer, to, who) in [(&mut a, alices, "alice"), (&mut b, bobs, "bob")] {
            peer.client.send_next_under(SentId::from_bytes([0x44; 16]));
            ids.push((alices, bobs, format!("{who} in {place}"), peer.client.send(to, say(&format!("{who} in {place}"))).await.unwrap()));
            let _ = peer.client.maintenance().await;
        }
    }
    sync_until(&mut a.client, &mut a.feed, "alice reads all", |k| ids.iter().all(|(place, _, text, _)| has(k, *place, text))).await;
    sync_until(&mut b.client, &mut b.feed, "bob reads all", |k| ids.iter().all(|(_, place, text, _)| has(k, *place, text))).await;
    for (alices, bobs, text, id) in &ids {
        assert_eq!((named(&a.client, *alices, text).id, named(&b.client, *bobs, text).id), (*id, *id), "{text}");
    }
    assert_eq!(ids.iter().map(|i| i.3).collect::<std::collections::HashSet<_>>().len(), 4);
    planes.cleanup().await;
}

/// A member who left a group and came back is a new author; a moderator's
/// delete takes the one message it names, whoever else sent its id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_comes_back_and_a_moderator_touch_only_the_message_named() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b, mut c, _) = three(&planes).await;
    let club = group_of(&mut a, &mut [&mut b, &mut c], "Club").await;
    let first = copy(&mut c, club, "carol, the first time").await;
    for p in [&mut a, &mut b] {
        sync_until(&mut p.client, &mut p.feed, "carol's first", |k| has(k, club, "carol, the first time")).await;
    }
    let devices = |k: &Client, n: u32| k.groups().iter().any(|g| g.conversation == club && !g.removed && g.devices == n);
    let carol = c.client.group_members(club).unwrap().into_iter().find(|m| m.me).unwrap().member;
    a.client.remove_group_member(club, carol).await.unwrap();
    for p in [&mut a, &mut b] {
        sync_until(&mut p.client, &mut p.feed, "carol is out", |k| devices(k, 2)).await;
    }
    sync_until(&mut c.client, &mut c.feed, "carol knows", |k| k.group_members(club).is_err()).await;

    let group_id = a.client.group_id(club).unwrap();
    a.client.add_group_members(club, &[c.client.group_key_package(&group_id, "").unwrap()]).await.unwrap();
    for p in [&mut a, &mut b] {
        sync_until(&mut p.client, &mut p.feed, "carol is back", |k| devices(k, 3)).await;
    }
    let invitation = a.client.group_invitations(club).unwrap().remove(0);
    c.client.join_group(&invitation, "Club").await.unwrap();
    let second = copy(&mut c, club, "carol, the second time").await;
    let bobs = copy(&mut b, club, "bob").await;
    let all = |k: &Client| has(k, club, "carol, the second time") && has(k, club, "bob");
    everyone(&mut [&mut a, &mut b, &mut c], "the three messages", all).await;
    assert!(first != second && second != bobs && first != bobs);
    for k in [&a.client, &b.client] {
        assert_eq!(["carol, the first time", "carol, the second time", "bob"].map(|t| named(k, club, t).id), [first, second, bobs]);
    }

    a.client.moderator_delete(club, vec![second]).await.unwrap();
    everyone(&mut [&mut a, &mut b, &mut c], "the moderator's delete", |k| page(k, club).iter().all(|m| m.id != second)).await;
    for k in [&a.client, &b.client] {
        assert_eq!((by_id(k, club, first).text(), by_id(k, club, bobs).text()), (Some("carol, the first time"), Some("bob")));
    }
    assert_eq!(by_id(&c.client, club, bobs).text(), Some("bob"));
    planes.cleanup().await;
}

/// Two devices of one account, their contact and members who came at
/// different times give a message the same name, and a message sent again
/// after a failure keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_device_gives_a_message_the_same_name() {
    let planes = Planes::start(Options::default()).await;
    let (mut a, mut b, mut c, _) = three(&planes).await;
    let club = group_of(&mut a, &mut [&mut b], "Club").await;

    let mut laptop = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    laptop.register("bob-laptop", "laptop long password", "Bob").await.unwrap();
    let mut laptop_feed = laptop.connect_feed().await.unwrap();
    // Bob is one side of a single conversation; Alice's group is not his to offer.
    let requests = laptop.household_enrol(&b.client.household_offer().unwrap()).unwrap();
    let granted = b.client.household_certify(b"laptop household key", &requests[0]).await.unwrap();
    let batches = laptop.household_enrolled(&granted).unwrap();
    let mut packages = Vec::new();
    for batch in &batches {
        let Payload::KeyPackages(kps) = Payload::decode(batch).unwrap() else { panic!("key packages expected") };
        packages.extend(kps);
    }
    let raw = b.client.contacts()[0].group_id.clone();
    let kp = packages.iter().find(|k| k.group_id.as_bytes()[..] == raw[..]).expect("a KeyPackage for the conversation");
    let welcome = b.client.household_add_device(&b.contact, &kp.key_package).await.unwrap();
    let (a_b, b_a) = (direct(&a.contact), direct(&b.contact));
    mark(&mut b, b_a, "the laptop is in").await;
    sync_until(&mut a.client, &mut a.feed, "the laptop's commit", |k| has(k, a_b, "the laptop is in")).await;
    mark(&mut a, a_b, "hello laptop").await;
    sync_until(&mut b.client, &mut b.feed, "the commit merged", |k| has(k, b_a, "hello laptop")).await;
    let transparency = b.client.household_transparency(&b.contact).unwrap();
    let on_laptop = direct(&laptop.household_join(&welcome, &transparency).unwrap());

    // From the contact, from the first device and from the second one,
    // each under one id sent.
    let ids = [copy(&mut a, a_b, "from alice").await, copy(&mut b, b_a, "from the phone").await];
    laptop.send_next_under(SentId::from_bytes([0x11; 16]));
    let from_laptop = laptop.send(on_laptop, say("from the laptop")).await.unwrap();
    let _ = laptop.maintenance().await;
    let texts = ["from alice", "from the phone", "from the laptop"];
    let all = |k: &Client, place| texts.iter().all(|t| has(k, place, t));
    sync_until(&mut a.client, &mut a.feed, "alice has all", |k| all(k, a_b)).await;
    sync_until(&mut b.client, &mut b.feed, "the phone has all", |k| all(k, b_a)).await;
    sync_until(&mut laptop, &mut laptop_feed, "the laptop has all", |k| all(k, on_laptop)).await;
    for (k, place) in [(&a.client, a_b), (&b.client, b_a), (&laptop, on_laptop)] {
        assert_eq!(texts.map(|t| named(k, place, t).id), [ids[0], ids[1], from_laptop]);
    }
    // A change made on one of them reaches it on the others.
    laptop.edit_message(on_laptop, from_laptop, "edited on the laptop").await.unwrap();
    let _ = laptop.maintenance().await;
    let edited = |k: &Client, place| by_id(k, place, from_laptop).text() == Some("edited on the laptop");
    sync_until(&mut a.client, &mut a.feed, "the laptop's edit", |k| edited(k, a_b)).await;
    sync_until(&mut b.client, &mut b.feed, "the laptop's edit on the phone", |k| edited(k, b_a)).await;

    // Refused at first, sent again later: the name stays.
    planes.proxy.kill("/v2/poste/rpc");
    planes.proxy.refuse(true);
    a.client.send_next_under(SentId::from_bytes([0x22; 16]));
    let queued = a.client.send(a_b, say("sent again")).await.unwrap();
    assert!(a.client.pending_deposits() > 0, "nothing left yet");
    planes.proxy.refuse(false);
    sync_until(&mut a.client, &mut a.feed, "the retry", |k| k.pending_deposits() == 0).await;
    sync_until(&mut b.client, &mut b.feed, "the message sent again", |k| has(k, b_a, "sent again")).await;
    assert_eq!(named(&b.client, b_a, "sent again").id, queued);

    // Carol joins the group after a message under the same id.
    let before = copy(&mut a, club, "before carol").await;
    sync_until(&mut b.client, &mut b.feed, "bob reads", |k| has(k, club, "before carol")).await;
    let group_id = a.client.group_id(club).unwrap();
    a.client.add_group_members(club, &[c.client.group_key_package(&group_id, "").unwrap()]).await.unwrap();
    let three = |k: &Client| k.groups().iter().any(|g| g.conversation == club && g.devices == 3);
    sync_until(&mut a.client, &mut a.feed, "the add ordered", three).await;
    sync_until(&mut b.client, &mut b.feed, "bob sees carol", three).await;
    let invitation = a.client.group_invitations(club).unwrap().remove(0);
    assert_eq!(c.client.join_group(&invitation, "Club").await.unwrap(), club);
    let after = copy(&mut b, club, "after carol").await;
    sync_until(&mut a.client, &mut a.feed, "alice reads", |k| has(k, club, "after carol")).await;
    sync_until(&mut c.client, &mut c.feed, "carol reads", |k| has(k, club, "after carol")).await;
    for k in [&a.client, &b.client, &c.client] {
        assert_eq!(named(k, club, "after carol").id, after);
    }
    assert_eq!(named(&b.client, club, "before carol").id, before);
    assert!(!has(&c.client, club, "before carol"));
    assert_eq!(c.client.react(club, Reaction { target: before, emoji: Emoji::parse("\u{1f44d}").unwrap(), add: true }).await.err(), Some(CoreError::NotFound));
    b.client.edit_message(club, after, "edited for all").await.unwrap();
    everyone(&mut [&mut a, &mut c], "the edit", |k| by_id(k, club, after).text() == Some("edited for all")).await;
    assert!(received(&b.client, &b.contact, "sent again"));
    planes.cleanup().await;
}

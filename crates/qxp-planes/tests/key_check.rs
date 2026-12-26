//! A failed check of the safety number: the contact loses its mark
//! at once and is held like one whose key changed, until a check succeeds.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{pair, received, sync_until, NativePlatform, Options, Peer, Planes};
use qxp_core::client::contacts::QrCheck;
use qxp_core::client::Client;
use qxp_core::CoreError;

/// (verified, marked changed, held)
fn trust(peer: &Peer) -> (bool, bool, bool) {
    let c = &peer.client;
    (c.contacts()[0].verified, c.key_changed(&peer.contact), c.unconfirmed_key(&peer.contact).is_some())
}

const VERIFIED: (bool, bool, bool) = (true, false, false);
const FAILED: (bool, bool, bool) = (false, true, true);

fn verify(bob: &mut Peer, alice: &Peer) {
    let shown = alice.client.safety_qr(&alice.contact).unwrap();
    assert_eq!(bob.client.verify_qr(&bob.contact, &shown).unwrap(), QrCheck::Match);
    assert_eq!(trust(bob), VERIFIED);
}

/// The code of somebody else in place of Alice's.
fn scan_another(bob: &mut Peer) {
    let own = bob.client.safety_qr(&bob.contact).unwrap();
    assert_eq!(bob.client.verify_qr(&bob.contact, &own).unwrap(), QrCheck::Mismatch);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_that_does_not_match_takes_the_mark_away_until_a_check_succeeds() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    verify(&mut bob, &alice);
    scan_another(&mut bob);
    assert_eq!(trust(&bob), FAILED);
    let to = bob.contact.clone();
    let refused = bob.client.send_text(&to, "refused").await;
    assert!(matches!(refused, Err(CoreError::KeyUnconfirmed { .. })), "{refused:?}");

    let (saved, store) = (bob.client.export_state().unwrap(), bob.client.export_message_store().unwrap());
    bob.client = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    bob.client.import_message_store(&store).unwrap();
    assert_eq!(trust(&bob), FAILED, "after a restart");
    let refused = bob.client.send_text(&to, "refused").await;
    assert!(matches!(refused, Err(CoreError::KeyUnconfirmed { .. })), "{refused:?}");

    verify(&mut bob, &alice);
    bob.client.send_text(&to, "after the check").await.unwrap();
    let from = alice.contact.clone();
    sync_until(&mut alice.client, &mut alice.feed, "alice reads on", |c| received(c, &from, "after the check")).await;
    assert!(!received(&alice.client, &from, "refused"));
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn numbers_said_not_to_match_do_the_same_and_only_for_the_key_compared() {
    let planes = Planes::start(Options::default()).await;
    let (mut alice, mut bob) = pair(&planes).await;
    let to = bob.contact.clone();
    let key = bob.client.safety(&to).unwrap().key;
    bob.client.check_failed(&to, &key).unwrap();
    assert_eq!(trust(&bob), FAILED, "never verified: held all the same");
    let refused = bob.client.send_text(&to, "refused").await;
    assert!(matches!(refused, Err(CoreError::KeyUnconfirmed { .. })), "{refused:?}");
    bob.client.confirm_key(&to, &key).unwrap();
    bob.client.send_text(&to, "after the choice").await.unwrap();

    verify(&mut bob, &alice);
    // Opened and closed, or a code that is no safety number: no check took place.
    let _ = bob.client.safety(&to).unwrap();
    let invitation = alice.client.create_invite().await.unwrap();
    assert_eq!(bob.client.verify_qr(&to, &invitation).unwrap_err(), CoreError::Invalid);
    let other = alice.client.safety(&alice.contact).unwrap().key;
    assert!(matches!(bob.client.check_failed(&to, &other), Err(CoreError::Conflict(_))), "another key");
    assert_eq!(trust(&bob), VERIFIED);

    bob.client.check_failed(&to, &key).unwrap();
    assert_eq!(trust(&bob), FAILED);
    // "Continue anyway" lets messages leave, not the mark; another failed check holds again.
    bob.client.confirm_key(&to, &key).unwrap();
    assert_eq!(trust(&bob), (false, true, false));
    bob.client.check_failed(&to, &key).unwrap();
    assert_eq!(trust(&bob), FAILED);
    bob.client.set_verified(&to, Some(&key)).unwrap();
    assert_eq!(trust(&bob), VERIFIED);
    planes.cleanup().await;
}

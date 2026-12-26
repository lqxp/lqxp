//! Call history through the real planes: each device logs the calls
//! it placed or that rang there, with outcome and duration from its own
//! clock; a caller's forged answer cannot mark a call answered; entries
//! follow the conversation's disappearing timer and go with the contact;
//! the history is in the encrypted state only, never on the server.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{pair_with, sync_until, NativePlatform, Peer, Planes};
use qxp_core::call::machine::Answer;
use qxp_core::client::calls::CallConn;
use qxp_core::client::call_log::CallLogEntry;
use qxp_core::client::Client;
use qxp_core::content::CallControl;
use qxp_core::model::{CallDirection, CallEnd, CallId, CallMedia, CallState, ContentType, ConversationId, ExpiryTimer, OutgoingContent};
use qxp_core::CoreError;
use sqlx::Row;

const AUDIO: CallMedia = CallMedia { audio: true, video: false, screen: false };
const MINUTE: u64 = 60_000;

fn state(client: &Client, call: &CallId) -> Option<CallState> {
    client.call_view(call).map(|v| v.state)
}

fn entry(client: &Client, call: &CallId) -> CallLogEntry {
    client.call_log().into_iter().find(|e| e.id == *call).unwrap_or_else(|| panic!("no entry for {call:?}"))
}

async fn feed_until(peer: &mut Peer, what: &str, done: impl Fn(&Client) -> bool) {
    sync_until(&mut peer.client, &mut peer.feed, what, done).await;
    peer.client.take_events();
}

/// Drives both Studio links until both calls are active.
async fn both_active(a: &mut Client, a_conn: &mut CallConn, b: &mut Client, b_conn: &mut CallConn, call: &CallId) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while state(a, call) != Some(CallState::Active) || state(b, call) != Some(CallState::Active) {
        assert!(Instant::now() < deadline, "timed out waiting for both active");
        a.sync_call(a_conn, 100).await.unwrap();
        b.sync_call(b_conn, 100).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_device_logs_its_calls_locally() {
    let planes = Planes::start(common::Options::one_slot()).await;
    let (oa, ob) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (mut a, mut b) = pair_with(&planes, NativePlatform::shifted(oa.clone()), NativePlatform::shifted(ob.clone())).await;
    let (ca, cb) = (ConversationId::from_text(&a.contact).unwrap(), ConversationId::from_text(&b.contact).unwrap());
    assert!(a.client.call_log().is_empty());

    // Declined: an outgoing call on Alice's side, not a missed one on Bob's.
    let declined = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    feed_until(&mut b, "bob rings", |c| state(c, &declined) == Some(CallState::Ringing)).await;
    b.client.decline_call(&declined).await.unwrap();
    feed_until(&mut a, "alice reads the decline", |c| c.call_view(&declined).is_none()).await;
    let (sent, got) = (entry(&a.client, &declined), entry(&b.client, &declined));
    assert_eq!((sent.conversation, sent.direction, sent.end, sent.missed, sent.answered), (ca, CallDirection::Outgoing, CallEnd::Declined, false, false));
    assert_eq!((got.conversation, got.direction, got.end, got.missed, got.duration_ms), (cb, CallDirection::Incoming, CallEnd::Declined, false, 0));

    // The caller answers its own call for Bob, then cancels: refused, so
    // Bob's ring stays unanswered and counts as missed.
    let video = CallMedia { audio: true, video: true, screen: false };
    let missed = a.client.start_call(&a.contact, video).await.unwrap();
    feed_until(&mut b, "bob rings again", |c| state(c, &missed) == Some(CallState::Ringing)).await;
    let forged = CallControl::Answer(Answer::Accept, missed);
    a.client.send_content(&a.contact, ContentType::CallEvent.code(), 1, forged.encode()).await.unwrap();
    feed_until(&mut b, "bob refuses the forged answer", |c| c.diagnostics().calls.wrong_party == 1).await;
    a.client.cancel_call(&missed).await.unwrap();
    feed_until(&mut b, "bob reads the cancel", |c| c.call_view(&missed).is_none()).await;
    let got = entry(&b.client, &missed);
    assert_eq!((got.end, got.missed, got.answered, got.media), (CallEnd::Cancelled, true, false, video));
    assert!(!entry(&a.client, &missed).missed);

    // Answered: both sides log the time from the answer to the hang-up,
    // on their own clock.
    let talked = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    let mut a_conn = a.client.connect_call(&talked).await.unwrap();
    feed_until(&mut b, "bob rings a third time", |c| state(c, &talked) == Some(CallState::Ringing)).await;
    b.client.accept_call(&talked).await.unwrap();
    let mut b_conn = b.client.connect_call(&talked).await.unwrap();
    both_active(&mut a.client, &mut a_conn, &mut b.client, &mut b_conn, &talked).await;
    oa.fetch_add(90_000, Ordering::Relaxed);
    a.client.hang_up(&talked, Some(a_conn)).await.unwrap();
    let sent = entry(&a.client, &talked);
    assert!(sent.answered && !sent.missed && sent.duration_ms >= 90_000, "{sent:?}");
    feed_until(&mut b, "bob reads the hang-up", |c| c.call_view(&talked).is_none()).await;
    b.client.close_call(b_conn).await;
    let got = entry(&b.client, &talked);
    assert!(got.answered && !got.missed && got.end == CallEnd::RemoteHungUp, "{got:?}");

    // Newest first.
    let ids: Vec<CallId> = b.client.call_log().iter().map(|e| e.id).collect();
    assert_eq!(ids, [talked, missed, declined]);

    // Deleting one entry, then the rest.
    b.client.delete_call_log_entry(&missed).unwrap();
    assert_eq!(b.client.delete_call_log_entry(&missed), Err(CoreError::NotFound));
    assert_eq!(b.client.call_log().len(), 2);
    b.client.clear_call_log();
    assert!(b.client.call_log().is_empty());

    // With a one-minute timer an entry is erased a minute after the call,
    // from the state too.
    a.client.send(ca, OutgoingContent::ExpiryChange { timer: ExpiryTimer::Min1 }).await.unwrap();
    let short = a.client.start_call(&a.contact, AUDIO).await.unwrap();
    a.client.cancel_call(&short).await.unwrap();
    let e = entry(&a.client, &short);
    assert!(e.expires_ms.is_some());
    assert_eq!(a.client.call_log().len(), 4);
    oa.fetch_add(MINUTE + 1_000, Ordering::Relaxed);
    let _ = a.client.maintenance().await;
    assert!(a.client.call_log().iter().all(|e| e.id != short));
    let state_bytes = a.client.export_state().unwrap();
    assert!(!state_bytes.windows(short.to_text().len()).any(|w| w == short.to_text().as_bytes()));
    // The entries without a timer stay.
    assert_eq!(a.client.call_log().len(), 3);

    // Removing the contact removes its calls.
    a.client.remove_contact(&a.contact).unwrap();
    assert!(a.client.call_log().is_empty());

    // Nothing of the history on the server: no call id in any column.
    let mut admin = planes.database.admin().await;
    let columns = sqlx::query(
        "SELECT table_schema, table_name, column_name FROM information_schema.columns
         WHERE data_type = 'bytea' AND table_schema IN ('guichet', 'poste', 'vitrine')",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert!(columns.len() >= 10, "{}", columns.len());
    for row in &columns {
        let (schema, table, column): (String, String, String) = (row.get(0), row.get(1), row.get(2));
        let sql = format!("SELECT count(*) AS n FROM \"{schema}\".\"{table}\" WHERE position($1 IN \"{column}\") > 0");
        for id in [declined, missed, talked] {
            let n: i64 = sqlx::query(sqlx::AssertSqlSafe(sql.clone())).bind(id.as_bytes().to_vec()).fetch_one(&mut admin).await.unwrap().get("n");
            assert_eq!(n, 0, "{schema}.{table}.{column} holds a call id");
        }
    }
    planes.cleanup().await;
}

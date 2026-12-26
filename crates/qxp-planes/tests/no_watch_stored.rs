//! The labels a feed connection watches
//! live in the Poste's memory only. After a run with subscribed clients,
//! no table of any schema holds a watched label (beyond the feed items
//! themselves), no subscription or watch table exists, and the server's
//! logs at `trace` level (with the `log` bridge and the filter `qxp` installs)
//! carry no watched label, no session id, no login key, no account id and
//! no connection id. Typing signals likewise: their labels are watched
//! labels, and neither their sealed bytes nor the nonce of the signal
//! token that paid for them is stored or logged.
//!
//! The server runs on its own runtime (`common::process`): log events are
//! told apart by the thread that emits them. A positive control proves the
//! search: the clients' own trace logs do show the labels they send.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::HashSet;

use common::logs::found;
use common::process::ServerProcess;
use common::{pair_with, received, send, sync_until, FeedMeter, NativePlatform, Options};
use qxp_core::client::Client;
use qxp_core::model::ConversationId;
use qxp_core::tokens::Context;
use qxp_wire::body::WatchEntry;
use sqlx::Row;

/// `key`, `key_id` or `key-id` followed by `=` or `:` and a number: an
/// account or connection id logged as a value (SQL text has `$n` there).
fn id_values(text: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, _) in text.match_indices(key) {
        let rest = &text[i + key.len()..];
        let rest = rest.strip_prefix("_id").or_else(|| rest.strip_prefix("-id")).unwrap_or(rest);
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':')) else { continue };
        if rest.trim_start().starts_with(|c: char| c.is_ascii_digit()) {
            out.push(text[i..(i + 40).min(text.len())].to_owned());
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_watched_label_is_stored_or_logged() {
    let logs = common::logs::capture();

    let server = ServerProcess::start(Options::default()).await;
    let planes = server.planes();
    let meters = [FeedMeter::default(), FeedMeter::default(), FeedMeter::default()];
    let (mut a, mut b) = pair_with(
        planes,
        NativePlatform::metered(meters[0].clone(), None),
        NativePlatform::metered(meters[1].clone(), None),
    )
    .await;
    let mut carol = Client::new(planes.client_config(), NativePlatform::metered(meters[2].clone(), None), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();
    // An invitation nobody answers: its entry is watched and never carries
    // an item, so only the watch could reveal it.
    carol.create_invite().await.unwrap();
    for i in 1..=10 {
        send(&mut a.client, &a.contact, &format!("m-{i:03}")).await;
    }
    sync_until(&mut b.client, &mut b.feed, "the ten", |c| received(c, &b.contact, "m-010")).await;
    send(&mut b.client, &b.contact, "reply").await;
    sync_until(&mut a.client, &mut a.feed, "reply", |c| received(c, &a.contact, "reply")).await;
    for _ in 0..5 {
        let _ = carol.sync_feed(&mut carol_feed, 100).await.unwrap();
    }
    // Bob has the conversation open while Alice types.
    let signal_tokens = |c: &Client| -> HashSet<Vec<u8>> {
        c.state().tokens.iter().filter(|t| t.context == Context::Signal.code()).map(|t| t.token.clone()).collect()
    };
    let deposit_tokens = |c: &Client| -> HashSet<Vec<u8>> {
        c.state().tokens.iter().filter(|t| t.context == Context::Deposit.code()).map(|t| t.token.clone()).collect()
    };
    let tokens_before = (signal_tokens(&a.client), deposit_tokens(&a.client));
    b.client.set_open_conversation(Some(ConversationId::from_text(&b.contact).unwrap()));
    let _ = b.client.sync_feed(&mut b.feed, 300).await.unwrap();
    assert!(a.client.typing(ConversationId::from_text(&a.contact).unwrap()).await.unwrap());
    send(&mut a.client, &a.contact, "after typing").await;
    sync_until(&mut b.client, &mut b.feed, "typing, then the message", |c| received(c, &b.contact, "after typing")).await;
    // Token nonces (RFC 9578: bytes 2..34 of the token).
    let nonces = |spent: HashSet<Vec<u8>>| -> Vec<Vec<u8>> { spent.iter().map(|t| t[2..34].to_vec()).collect() };
    let signal_nonces = nonces(tokens_before.0.difference(&signal_tokens(&a.client)).cloned().collect());
    let deposit_nonces = nonces(tokens_before.1.difference(&deposit_tokens(&a.client)).cloned().collect());
    assert_eq!(signal_nonces.len(), 1, "one signal token paid for the typing");
    assert!(!deposit_nonces.is_empty());
    let sealed_signals: Vec<Vec<u8>> = meters[1].lock().unwrap().signals.iter().map(|s| s[32..].to_vec()).collect();
    assert_eq!(sealed_signals.len(), 1, "Bob received the signal");
    // A reconnection sends a whole watch set again.
    let old = std::mem::replace(&mut b.feed, b.client.connect_feed().await.unwrap());
    old.close().await;
    let _ = b.client.sync_feed(&mut b.feed, 300).await.unwrap();
    carol_feed.close().await;
    a.feed.close().await;
    b.feed.close().await;

    // What the Poste learnt from the connections, minus what the feed
    // items carry anyway: label prefixes it saw only as watches (Carol's
    // open invitation).
    let watched: HashSet<WatchEntry> = meters.iter().flat_map(|m| m.lock().unwrap().watched.clone()).collect();
    let labels = common::item_labels_since(planes, 0).await;
    let secret: Vec<Vec<u8>> = watched
        .iter()
        .filter(|e| !labels.iter().any(|l| WatchEntry::of_label(l, e.bits()).is_ok_and(|x| x == **e)))
        .map(|e| e.prefix().to_be_bytes().to_vec())
        .collect();
    assert!(!secret.is_empty(), "every watched entry has items in the feed");

    // Every table and column of the database, as the administrator.
    let mut admin = planes.database.admin().await;
    let tables: Vec<(String, String)> = sqlx::query(
        "SELECT table_schema::text AS s, table_name::text AS t FROM information_schema.tables \
         WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap()
    .iter()
    .map(|r| (r.get("s"), r.get("t")))
    .collect();
    let schemas: HashSet<&str> = tables.iter().map(|(s, _)| s.as_str()).collect();
    for schema in ["guichet", "poste", "vitrine"] {
        assert!(schemas.contains(schema), "schema {schema} missing: {tables:?}");
    }
    let columns: Vec<String> = sqlx::query(
        "SELECT table_schema || '.' || table_name || '.' || column_name AS c FROM information_schema.columns \
         WHERE table_schema NOT IN ('pg_catalog', 'information_schema')",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("c"))
    .collect();
    for name in tables.iter().map(|(s, t)| format!("{s}.{t}")).chain(columns) {
        let lower = name.to_lowercase();
        assert!(
            !["watch", "subscri", "label_set", "connection"].iter().any(|w| lower.contains(w)),
            "a table or column for subscriptions: {name}"
        );
    }
    server.flush_account_writes().await;
    let mut dump = String::new();
    let mut rows = 0usize;
    for (schema, table) in &tables {
        // Names from the catalogue, quoted.
        let query = format!("SELECT t::text AS row FROM \"{schema}\".\"{table}\" t");
        for row in sqlx::query(sqlx::AssertSqlSafe(query)).fetch_all(&mut admin).await.unwrap() {
            dump.push_str(&row.get::<String, _>("row"));
            dump.push('\n');
            rows += 1;
        }
    }
    assert!(rows > 0 && dump.contains("\\x"), "the dump is empty");
    let stored = found(&dump, &secret);
    assert!(stored.is_empty(), "watched labels in the database: {stored:?}");
    // The search finds a spent token's nonce where one is stored.
    assert!(!found(&dump, &deposit_nonces).is_empty(), "positive control: no deposit token nonce in spent_tokens");
    // A spent signal token is recorded like any other (a restart must not
    // let it pay again); the signal itself and its label never are.
    assert!(!found(&dump, &signal_nonces).is_empty(), "spent signal token not in spent_tokens");
    let stored = found(&dump, &sealed_signals);
    assert!(stored.is_empty(), "sealed signal in the database: {stored:?}");

    // Identifiers of the accounts and sessions, for the log search.
    let mut ids: Vec<Vec<u8>> = Vec::new();
    for query in ["SELECT id AS v FROM guichet.sessions", "SELECT login_key AS v FROM guichet.accounts"] {
        for row in sqlx::query(query).fetch_all(&mut admin).await.unwrap() {
            ids.push(row.get::<Vec<u8>, _>("v"));
        }
    }
    assert!(ids.len() >= 6, "sessions and accounts of the three clients: {}", ids.len());
    server.cleanup().await;

    let server_log = String::from_utf8_lossy(&logs.server.lock().unwrap()).into_owned();
    let unfiltered = String::from_utf8_lossy(&logs.server_unfiltered.lock().unwrap()).into_owned();
    let client_log = String::from_utf8_lossy(&logs.client.lock().unwrap()).into_owned();
    eprintln!(
        "server log: {} bytes ({} unfiltered), client log: {} bytes",
        server_log.len(),
        unfiltered.len(),
        client_log.len()
    );
    // The capture works: the server's dependencies log every frame at
    // trace and `qxp`'s filter removes them; the search finds the labels in
    // the clients' own frame traces. tungstenite 0.24 logs a received frame
    // before unmasking it, so the watches never show in clear in the server
    // trace; the labels of the items the server writes do.
    assert!(!server_log.is_empty(), "nothing captured from the server threads");
    assert!(unfiltered.contains("TRACE"), "no trace event from the server");
    let written: Vec<Vec<u8>> = labels.iter().map(|l| l.to_vec()).collect();
    assert!(!found(&unfiltered, &written).is_empty(), "positive control: no item label in the unfiltered server trace");
    let leaked = found(&server_log, &written);
    assert!(leaked.is_empty(), "item labels in the server log: {:?}", &leaked[..leaked.len().min(5)]);
    assert!(!found(&client_log, &secret).is_empty(), "positive control: the search finds nothing");

    let leaked = found(&server_log, &secret);
    assert!(leaked.is_empty(), "watched labels in the server log: {:?}", &leaked[..leaked.len().min(5)]);
    let leaked = found(&server_log, &sealed_signals);
    assert!(leaked.is_empty(), "sealed signals in the server log: {leaked:?}");
    let leaked = found(&server_log, &signal_nonces);
    assert!(leaked.is_empty(), "signal token nonce in the server log: {leaked:?}");
    let leaked = found(&server_log, &ids);
    assert!(leaked.is_empty(), "session ids or login keys in the server log: {:?}", &leaked[..leaked.len().min(5)]);
    let leaked = id_values(&server_log, "account");
    assert!(leaked.is_empty(), "account ids in the server log: {leaked:?}");
    // The Poste's connection ids are a process counter: a logged one
    // would tie a connection's lines together.
    for key in ["conn", "connection", "session"] {
        let leaked = id_values(&server_log, key);
        assert!(leaked.is_empty(), "{key} ids in the server log: {leaked:?}");
    }
    assert!(!id_values("conn_id=7", "conn").is_empty(), "positive control: the id search finds nothing");
}

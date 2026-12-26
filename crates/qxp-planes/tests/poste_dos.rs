//! Feed connection limits under hostile use: `RESUME` retired, one slot
//! per connection, a `GOAWAY` only for the end of a slot, a server-side
//! failure or a stop, bounded past epoch rebuilds, paged catch-up, catch-up
//! connections, global watch budget, hostile watch entries, routing to the
//! watching connections only (PostgreSQL required, see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::Duration;

use common::{raw_connect, NativePlatform, NativeWs, Options, Planes};
use futures::{SinkExt, StreamExt};
use qxp_core::client::rpc::hello_message;
use qxp_core::client::Client;
use qxp_core::tokens::Context;
use qxp_planes::poste::feed::{DepositReq, CATCH_UP_PAGE, DEPOSIT_LOCK_WAIT_MS, OLD_TREE_REBUILDS, OLD_TREE_WAIT_MS};
use qxp_wire::body::{
    ErrorBody, ErrorCode, Goaway, Item, Subscribe, Subscribed, Watch, WatchEntry, ENVELOPE_LEN, LABEL_LEN,
    PROOF_INCLUSION, SUBSCRIBE_CATCH_UP, SUBSCRIBE_CHANNEL, SUBSCRIBE_LEN, SUBSCRIBE_LIVE, WATCH_ENTRY_LEN, WATCH_MAX_ENTRIES, WATCH_MAX_LEN,
};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane, TIERS};
use tokio_tungstenite::tungstenite::Message;

const PG: &str = "QXP_TEST_POSTGRES_URL";
const WAIT: Duration = Duration::from_secs(15);

type Label = [u8; LABEL_LEN];
type Record = (u8, u64, Vec<u8>);

/// `n` subscription tokens of a fresh account.
async fn subscribe_tokens(planes: &Planes, n: u32) -> Vec<Vec<u8>> {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register("subscriber", "a long enough password", "S").await.unwrap();
    c.refill_tokens(Context::Subscribe, qxp_planes::today(), n).await.unwrap();
    let tokens: Vec<Vec<u8>> = c
        .state()
        .tokens
        .iter()
        .filter(|t| t.context == Context::Subscribe.code())
        .map(|t| t.token.clone())
        .collect();
    assert!(tokens.len() >= n as usize, "{} tokens", tokens.len());
    tokens
}

fn message(records: &[(u8, u64, &[u8])]) -> Vec<u8> {
    let mut b = MessageBuilder::new(Direction::ClientToServer);
    for (code, rid, body) in records {
        b.push(*code, Flags::NONE, *rid, body).unwrap();
    }
    b.finish().unwrap()
}

/// A watch of the full entries (64 bits) of `labels`.
fn watch_body(labels: &[Label]) -> Vec<u8> {
    let entries: Vec<WatchEntry> = labels.iter().map(WatchEntry::full).collect();
    let mut out = vec![0u8; WATCH_MAX_LEN];
    let n = Watch::encode(&entries, &mut out).unwrap();
    out.truncate(n);
    out
}

/// Distinct labels `slot:u16 || tag:u32 || i:u16 || 0…` of the current
/// slot (a live connection serves the entries of its slot).
fn labels(tag: u32, n: usize) -> Vec<Label> {
    let slot = slot_field(qxp_planes::now_ms() / qxp_core::label::PROVISIONAL_SLOT_SETTINGS.slot_ms);
    (0..n)
        .map(|i| {
            let mut l = [0u8; LABEL_LEN];
            l[..2].copy_from_slice(&slot.to_be_bytes());
            l[2..6].copy_from_slice(&tag.to_be_bytes());
            l[6..8].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
            l
        })
        .collect()
}

fn slot_field(slot: u64) -> u16 {
    u16::try_from(slot & 0xffff).unwrap()
}

/// The next server message's records; `None` when the connection closed.
async fn next_records(ws: &mut NativeWs) -> Option<Vec<Record>> {
    loop {
        let next = tokio::time::timeout(WAIT, ws.next()).await.expect("server silent");
        match next {
            Some(Ok(Message::Binary(b))) => {
                let parsed = decode_message(&b, Direction::ServerToClient).unwrap();
                return Some(parsed.records().map(|r| (r.op, r.rid, r.body.to_vec())).collect());
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Text(_))) => panic!("text frame"),
            None | Some(Ok(Message::Close(_)) | Err(_)) => return None,
        }
    }
}

/// Everything until the server closes the connection.
async fn until_close(ws: &mut NativeWs) -> Vec<Record> {
    let mut all = Vec::new();
    while let Some(records) = next_records(ws).await {
        all.extend(records);
    }
    all
}

/// Everything before the `PONG` of a `PING` sent now: a session handles
/// requests in order, so what a previous request caused comes first.
async fn sync(ws: &mut NativeWs, rid: u64) -> Vec<Record> {
    ws.send(Message::Binary(message(&[(op::PING, rid, &[0u8; 8])]))).await.unwrap();
    let mut before = Vec::new();
    loop {
        let records = next_records(ws).await.expect("closed before PONG");
        for r in records {
            if r.0 == op::PONG && r.1 == rid {
                return before;
            }
            before.push(r);
        }
    }
}

fn error_code(records: &[Record]) -> Option<u16> {
    records
        .iter()
        .find(|r| r.0 == op::ERROR)
        .map(|r| ErrorBody::decode(&r.2).unwrap().code)
}

fn item_seqs(records: &[Record]) -> Vec<(u64, Label)> {
    records
        .iter()
        .filter(|r| r.0 == op::ITEM)
        .map(|r| {
            let item = Item::decode(&r.2).unwrap();
            (item.seq, item.label.try_into().unwrap())
        })
        .collect()
}

/// A feed connection after `WELCOME`, sending `SUBSCRIBE` for `slot`.
async fn subscribe_to(planes: &Planes, token: &[u8], slot: u64) -> NativeWs {
    subscribe_in(planes, token, slot, SUBSCRIBE_LIVE).await
}

async fn subscribe_in(planes: &Planes, token: &[u8], slot: u64, mode: u8) -> NativeWs {
    let mut ws = raw_connect(&format!("{}/v2/poste/feed", planes.ws_base), None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Poste).unwrap())).await.unwrap();
    next_records(&mut ws).await.expect("WELCOME");
    let mut body = [0u8; SUBSCRIBE_LEN];
    Subscribe { feed_id: 1, mode, slot: slot_field(slot), from_seq: 0, token }.encode(&mut body).unwrap();
    ws.send(Message::Binary(message(&[(op::SUBSCRIBE, 1, &body)]))).await.unwrap();
    ws
}

/// A live connection of the current slot.
async fn open_feed(planes: &Planes, token: &[u8]) -> (NativeWs, Subscribed) {
    subscribed(subscribe_to(planes, token, planes.slot_now()).await).await
}

async fn subscribed(mut ws: NativeWs) -> (NativeWs, Subscribed) {
    let records = next_records(&mut ws).await.expect("SUBSCRIBED");
    let r = records.iter().find(|r| r.0 == op::SUBSCRIBED).unwrap_or_else(|| panic!("{records:?}"));
    let sub = Subscribed::decode(&r.2).unwrap();
    (ws, sub)
}

/// A deposit straight into the hub (the deposit path itself is tested
/// elsewhere); returns its sequence number.
async fn deposit(planes: &Planes, label: &Label) -> u64 {
    let id = qxp_core::kdf::random::<16>().unwrap();
    let generation = qxp_core::kdf::random::<32>().unwrap();
    let envelope = vec![7u8; ENVELOPE_LEN];
    let req = DepositReq {
        id: &id,
        label,
        envelope: &envelope,
        generation_id: &generation,
        digest: qxp_core::kdf::random::<32>().unwrap(),
        nonce: qxp_core::kdf::random::<32>().unwrap(),
        token_day: qxp_planes::today(),
    };
    planes.poste.hub.deposit(&req, || Ok(())).await.unwrap()
}

fn poste_role(planes: &Planes) -> String {
    planes.database.roles.iter().find(|r| r.ends_with("_poste")).unwrap().clone()
}

async fn admin_exec(planes: &Planes, sql: String) {
    let mut admin = planes.database.admin().await;
    sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn goaway_only_for_a_server_failure_never_for_a_client_fault() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let mut tokens = subscribe_tokens(&planes, 4).await.into_iter();
    let no_goaway = |what: &str, records: &[Record]| {
        assert!(!records.iter().any(|r| r.0 == op::GOAWAY), "{what}: GOAWAY for a client fault: {records:?}");
    };

    // A WATCH with a repeated entry: closed, no GOAWAY.
    let (mut ws, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    let mut bad = watch_body(&labels(1, 2));
    bad.copy_within(2..2 + WATCH_ENTRY_LEN, 2 + WATCH_ENTRY_LEN);
    ws.send(Message::Binary(message(&[(op::WATCH_ADD, 2, &bad)]))).await.unwrap();
    no_goaway("bad WATCH", &until_close(&mut ws).await);

    // Beyond the per-connection quota (4 096): QUOTA, closed.
    let (mut ws, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    let all = labels(2, 5 * WATCH_MAX_ENTRIES);
    for (i, chunk) in all.chunks(WATCH_MAX_ENTRIES).enumerate() {
        let body = watch_body(chunk);
        if ws.send(Message::Binary(message(&[(op::WATCH_ADD, 10 + i as u64, &body)]))).await.is_err() {
            break;
        }
    }
    let records = until_close(&mut ws).await;
    assert_eq!(error_code(&records), Some(ErrorCode::Quota as u16), "{records:?}");
    no_goaway("watch quota", &records);

    // Beyond the request rate (64/s): QUOTA, closed.
    let (mut ws, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    let pings: Vec<(u8, u64, &[u8])> = (1..=16).map(|rid| (op::PING, rid, &[0u8; 8][..])).collect();
    for _ in 0..5 {
        if ws.send(Message::Binary(message(&pings))).await.is_err() {
            break;
        }
    }
    let records = until_close(&mut ws).await;
    assert_eq!(error_code(&records), Some(ErrorCode::Quota as u16));
    no_goaway("rate limit", &records);

    // A server-side failure (the database refuses the catch-up read):
    // GOAWAY `Unavailable`, which carries nothing a later connection could
    // present.
    let label = labels(3, 1)[0];
    deposit(&planes, &label).await;
    let (mut ws, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    let role = poste_role(&planes);
    admin_exec(&planes, format!("REVOKE SELECT ON poste.feed_items FROM {role}")).await;
    ws.send(Message::Binary(message(&[(op::WATCH_ADD, 2, &watch_body(&[label]))]))).await.unwrap();
    let records = until_close(&mut ws).await;
    admin_exec(&planes, format!("GRANT SELECT ON poste.feed_items TO {role}")).await;
    let goaway = records.iter().find(|r| r.0 == op::GOAWAY).unwrap_or_else(|| panic!("no GOAWAY: {records:?}"));
    assert_eq!(goaway.2.len(), 6, "reason and retry time only");
    let goaway = Goaway::decode(&goaway.2).unwrap();
    assert_eq!(goaway.reason, ErrorCode::Unavailable as u16);
    assert_eq!(planes.poste.feeds_failed.load(std::sync::atomic::Ordering::Relaxed), 1);
    planes.cleanup().await;
}

/// A connection that sends an unknown operation flagged `MUST_UNDERSTAND`
/// instead of `SUBSCRIBE` is closed before any item, and nothing is spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_op_instead_of_subscribe_closes_the_feed() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let label = labels(4, 1)[0];
    deposit(&planes, &label).await;
    let mut ws = raw_connect(&format!("{}/v2/poste/feed", planes.ws_base), None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Poste).unwrap())).await.unwrap();
    next_records(&mut ws).await.expect("WELCOME");
    // A token-like body under a code no operation uses.
    let mut old = vec![0u8; 40];
    old[..32].copy_from_slice(&[0xab; 32]);
    // Built by hand: the encoder refuses an unknown op.
    let mut frame = vec![0x08, 0x01, 1, 40];
    frame.extend_from_slice(&old);
    frame.extend_from_slice(&[op::COVER, 0, 0]);
    let fill = 512 - frame.len() - 2;
    frame.extend_from_slice(&[u8::try_from(fill & 0x7f).unwrap() | 0x80, u8::try_from(fill >> 7).unwrap()]);
    frame.resize(512, 0);
    assert!(matches!(decode_message(&frame, Direction::ClientToServer), Err(qxp_wire::WireError::UnsupportedOp)));
    ws.send(Message::Binary(frame)).await.unwrap();
    let records = until_close(&mut ws).await;
    assert!(records.iter().all(|r| r.0 == op::ERROR), "{records:?}");
    assert!(item_seqs(&records).is_empty());
    planes.cleanup().await;
}

/// A live `SUBSCRIBE` names the current slot, or the next one inside the
/// rotation window. Any other slot is refused with `WRONG_SLOT` before its
/// token is spent (the same token then subscribes), and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_subscribe_for_another_slot_is_refused() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options { slot_ms: 6_000, rotation_window_ms: 1_000, ..Options::default() }).await;
    let token = subscribe_tokens(&planes, 1).await.remove(0);
    let before = planes.poste.slot_refusals.load(std::sync::atomic::Ordering::Relaxed);
    // Away from the window, so "next" is outside it.
    while qxp_planes::now_ms() % 6_000 > 3_000 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let now = planes.slot_now();
    // (A slot 65 536 away has the same 16-bit field: it is the current one.)
    for (what, slot) in [("next, before its window", now + 1), ("previous", now - 1), ("far ahead", now + 40_000)] {
        let mut ws = subscribe_to(&planes, &token, slot).await;
        let records = until_close(&mut ws).await;
        assert_eq!(error_code(&records), Some(ErrorCode::WrongSlot as u16), "{what}: {records:?}");
        assert!(!records.iter().any(|r| r.0 == op::SUBSCRIBED), "{what}");
    }
    let after = planes.poste.slot_refusals.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(after - before, 3);
    // Unspent: the token still opens the current slot.
    let (_ws, sub) = open_feed(&planes, &token).await;
    assert_eq!(u64::from(sub.slot), planes.slot_now() & 0xffff);
    planes.cleanup().await;
}

/// A token spent on a subscription cannot open a second one: a replayed
/// `SUBSCRIBE` is refused as a double spend, even for the same slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_subscribe_is_refused() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let token = subscribe_tokens(&planes, 1).await.remove(0);
    let (first, _) = open_feed(&planes, &token).await;
    let mut ws = subscribe_to(&planes, &token, planes.slot_now()).await;
    let records = until_close(&mut ws).await;
    assert_eq!(error_code(&records), Some(ErrorCode::DoubleSpend as u16), "{records:?}");
    drop(first);
    planes.cleanup().await;
}

/// A live connection watches its own slot only (the slot before only
/// during the window after its start); a catch-up connection only earlier
/// slots. Any other entry is refused (`WRONG_SLOT`), the connection closed
/// and the refusal counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entries_of_a_slot_not_served_are_refused() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let mut tokens = subscribe_tokens(&planes, 7).await.into_iter();
    let now = planes.slot_now();
    let entry_of = |slot: u64| WatchEntry::new(64, u64::from(slot_field(slot)) << 48).unwrap();
    let body = |e: WatchEntry| {
        let mut out = vec![0u8; WATCH_MAX_LEN];
        let n = Watch::encode(&[e], &mut out).unwrap();
        out.truncate(n);
        out
    };
    let (mut ws, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    ws.send(Message::Binary(message(&[(op::WATCH_SET, 2, &body(entry_of(now)))]))).await.unwrap();
    assert_eq!(error_code(&sync(&mut ws, 3).await), None, "its own slot is served");
    let (mut catch_up, _) = subscribed(subscribe_in(&planes, &tokens.next().unwrap(), now, SUBSCRIBE_CATCH_UP).await).await;
    catch_up.send(Message::Binary(message(&[(op::WATCH_ADD, 2, &body(entry_of(now - 3)))]))).await.unwrap();
    assert_eq!(error_code(&sync(&mut catch_up, 3).await), None, "an earlier slot is caught up");
    let before = planes.poste.slot_refusals.load(std::sync::atomic::Ordering::Relaxed);
    for (mode, slot) in [(SUBSCRIBE_LIVE, now - 3), (SUBSCRIBE_LIVE, now + 1), (SUBSCRIBE_LIVE, now + 30_000), (SUBSCRIBE_CATCH_UP, now), (SUBSCRIBE_CATCH_UP, now + 1)] {
        let (mut ws, _) = subscribed(subscribe_in(&planes, &tokens.next().unwrap(), now, mode).await).await;
        ws.send(Message::Binary(message(&[(op::WATCH_ADD, 2, &body(entry_of(slot)))]))).await.unwrap();
        let records = until_close(&mut ws).await;
        assert_eq!(error_code(&records), Some(ErrorCode::WrongSlot as u16), "mode {mode}, slot {slot}: {records:?}");
    }
    assert_eq!(planes.poste.slot_refusals.load(std::sync::atomic::Ordering::Relaxed) - before, 5);
    assert_eq!(planes.poste.watched_labels(), 1);
    planes.cleanup().await;
}

/// Labels like [`labels`], of `slot`.
fn labels_of_slot(slot: u64, tag: u32, n: usize) -> Vec<Label> {
    let mut out = labels(tag, n);
    for l in &mut out {
        l[..2].copy_from_slice(&slot_field(slot).to_be_bytes());
    }
    out
}

/// Records (with their flags) until the one answering `rid` with `END`.
async fn until_end(ws: &mut NativeWs, rid: u64) -> Vec<(u8, Flags, u64, Vec<u8>)> {
    let mut all = Vec::new();
    loop {
        let next = tokio::time::timeout(WAIT, ws.next()).await.expect("server silent");
        let Some(Ok(Message::Binary(b))) = next else {
            match next {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                other => panic!("closed before END: {other:?}"),
            }
        };
        let parsed = decode_message(&b, Direction::ServerToClient).unwrap();
        for r in parsed.records() {
            let end = r.flags.is_end() && r.rid == rid;
            all.push((r.op, r.flags, r.rid, r.body.to_vec()));
            if end {
                return all;
            }
        }
    }
}

/// A catch-up connection answers each request with the stored items of
/// its entries and their proofs, ending with the current checkpoint under
/// the request id and `END`; it sends no live item, holds the entries in
/// the global budget only meanwhile, and refuses a slot beyond retention
/// with `NOT_FOUND` for that request (the connection goes on).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catch_up_entries_are_released_after_end() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let now = planes.slot_now();
    let watched = labels_of_slot(now - 2, 21, 3);
    let mut expected = Vec::new();
    for label in watched.iter().cycle().take(9) {
        expected.push(deposit(&planes, label).await);
    }
    deposit(&planes, &labels_of_slot(now - 2, 22, 1)[0]).await;
    planes.poste.hub.tick().await.unwrap();
    let token = subscribe_tokens(&planes, 1).await.remove(0);
    let (mut ws, _) = subscribed(subscribe_in(&planes, &token, now, SUBSCRIBE_CATCH_UP).await).await;
    ws.send(Message::Binary(message(&[(op::WATCH_ADD, 7, &watch_body(&watched))]))).await.unwrap();
    let records = until_end(&mut ws, 7).await;
    let items: Vec<u64> = records.iter().filter(|r| r.0 == op::ITEM).map(|r| Item::decode(&r.3).unwrap().seq).collect();
    assert_eq!(items, expected, "every stored item of the entries once, in order");
    assert!(records.iter().any(|r| r.0 == op::PROOF && r.2 == 0), "pushed paths");
    let last = records.last().unwrap();
    assert_eq!((last.0, last.2), (op::CHECKPOINT, 7), "ends with the checkpoint under the request id");
    assert_eq!(planes.poste.watched_labels(), 0, "entries released after END");

    // No live item: a new deposit under a watched label never comes.
    deposit(&planes, &watched[0]).await;
    planes.poste.hub.tick().await.unwrap();
    let after = sync(&mut ws, 8).await;
    assert!(!after.iter().any(|r| r.0 == op::ITEM), "{after:?}");

    // Nine days back with seven days of retention: NOT_FOUND, and the
    // connection still answers.
    let old = labels_of_slot(now - 9 * 24, 23, 1);
    ws.send(Message::Binary(message(&[(op::WATCH_ADD, 9, &watch_body(&old))]))).await.unwrap();
    let records = sync(&mut ws, 10).await;
    let err = records.iter().find(|r| r.0 == op::ERROR).unwrap_or_else(|| panic!("{records:?}"));
    assert_eq!((err.1, ErrorBody::decode(&err.2).unwrap().code), (9, ErrorCode::NotFound as u16));
    assert_eq!(planes.poste.watched_labels(), 0);
    planes.cleanup().await;
}

/// The Poste closes a live connection at the end of its slot plus the
/// rotation window, with `GOAWAY` `Expired`, after the items of its slot
/// deposited until then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_connection_closes_at_its_slot_end() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options { slot_ms: 3_000, rotation_window_ms: 750, ..Options::default() }).await;
    let token = subscribe_tokens(&planes, 1).await.remove(0);
    let (mut ws, sub) = open_feed(&planes, &token).await;
    let slot = qxp_core::label::full_slot(sub.slot, planes.slot_now());
    let mut label = labels(5, 1)[0];
    label[..2].copy_from_slice(&slot_field(slot).to_be_bytes());
    ws.send(Message::Binary(message(&[(op::WATCH_SET, 2, &watch_body(&[label]))]))).await.unwrap();
    sync(&mut ws, 3).await;
    // Deposited in the window after the slot ended: still delivered.
    let close_at = (slot + 1) * 3_000 + 750;
    while qxp_planes::now_ms() < (slot + 1) * 3_000 + 100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let late = deposit(&planes, &label).await;
    let records = until_close(&mut ws).await;
    let closed = qxp_planes::now_ms();
    assert!(item_seqs(&records).iter().any(|(seq, _)| *seq == late), "{records:?}");
    let goaway = records.iter().find(|r| r.0 == op::GOAWAY).unwrap_or_else(|| panic!("no GOAWAY: {records:?}"));
    assert_eq!(Goaway::decode(&goaway.2).unwrap(), Goaway { reason: ErrorCode::Expired as u16, retry_after_ms: 0 });
    assert!(closed >= close_at && closed < close_at + 2_000, "closed at {closed}, due at {close_at}");
    planes.cleanup().await;
}

/// A flood of live connections from one holder of tokens: each one costs
/// a subscription token (a spent one opens nothing), holds its share of the
/// global watch budget, and ends with its slot, giving the share back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_flood_is_paid_for_and_ends_with_its_slot() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    const FLOOD: usize = 20;
    const SLOT_MS: u64 = 8_000;
    let planes = Planes::start(Options { slot_ms: SLOT_MS, rotation_window_ms: 2_000, ..Options::default() }).await;
    let tokens = subscribe_tokens(&planes, u32::try_from(FLOOD).unwrap()).await;
    // The flood opens at the start of a slot: every connection is then for
    // that slot and still open when they are counted (10 s), however long
    // the 20 openings take on a loaded machine. Started late in a slot,
    // the first ones closed with it before the count.
    let phase = qxp_planes::now_ms() % SLOT_MS;
    if phase > 200 {
        tokio::time::sleep(Duration::from_millis(SLOT_MS - phase + 50)).await;
    }
    let mut flood = Vec::new();
    for (i, token) in tokens.iter().take(FLOOD).enumerate() {
        let (mut ws, sub) = open_feed(&planes, token).await;
        let entry = WatchEntry::new(64, (u64::from(sub.slot) << 48) | i as u64).unwrap();
        let mut body = vec![0u8; WATCH_MAX_LEN];
        let n = Watch::encode(&[entry], &mut body).unwrap();
        ws.send(Message::Binary(message(&[(op::WATCH_SET, 2, &body[..n])]))).await.unwrap();
        assert_eq!(error_code(&sync(&mut ws, 3).await), None);
        flood.push(ws);
    }
    assert_eq!(planes.poste.watched_labels(), FLOOD);
    // A token already spent opens nothing.
    let mut ws = subscribe_to(&planes, &tokens[0], planes.slot_now()).await;
    let records = until_close(&mut ws).await;
    assert_eq!(error_code(&records), Some(ErrorCode::DoubleSpend as u16), "{records:?}");
    // Every connection ends with its slot.
    for mut ws in flood {
        let records = until_close(&mut ws).await;
        let goaway = records.iter().find(|r| r.0 == op::GOAWAY).unwrap_or_else(|| panic!("{records:?}"));
        assert_eq!(Goaway::decode(&goaway.2).unwrap().reason, ErrorCode::Expired as u16);
    }
    let deadline = std::time::Instant::now() + WAIT;
    while planes.poste.watched_labels() != 0 {
        assert!(std::time::Instant::now() < deadline, "{} entries still held", planes.poste.watched_labels());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    planes.cleanup().await;
}

/// Deposits until the feed rotated past `epochs` full epochs.
async fn fill_epochs(planes: &Planes, epochs: u64) {
    let label = labels(9, 1)[0];
    let mut now = qxp_planes::now_ms();
    while planes.poste.hub.snapshot().await.epoch < epochs {
        for _ in 0..16 {
            deposit(planes, &label).await;
        }
        // Checkpoint, then rotation (the time only moves forward).
        now += 1_000;
        planes.poste.hub.tick_at(now).await.unwrap();
        now += 1_000;
        planes.poste.hub.tick_at(now).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn past_epoch_trees_are_rebuilt_once_and_never_beyond_the_slots() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options {
        epoch_max_items: 16,
        ..Options::default()
    })
    .await;
    fill_epochs(&planes, 4).await;
    let hub = planes.poste.hub.clone();
    let before = hub.old_tree_rebuilds();

    // 32 requests for the same cold epoch: one rebuild, every answer right.
    let mut waiting = Vec::new();
    for leaf in 0..32u64 {
        let hub = hub.clone();
        waiting.push(tokio::spawn(async move { hub.proof(PROOF_INCLUSION, 0, leaf % 16, 16).await }));
    }
    for w in waiting {
        assert!(w.await.unwrap().is_ok());
    }
    assert_eq!(hub.old_tree_rebuilds(), before + 1, "concurrent misses share one rebuild");
    // Cached afterwards; unknown sizes and epochs are NOT_FOUND.
    hub.proof(PROOF_INCLUSION, 0, 3, 16).await.unwrap();
    assert_eq!(hub.old_tree_rebuilds(), before + 1);
    assert_eq!(hub.proof(PROOF_INCLUSION, 0, 3, 17).await, Err(ErrorCode::NotFound));
    assert_eq!(hub.proof(PROOF_INCLUSION, 99, 0, 1).await, Err(ErrorCode::NotFound));

    // Every rebuild slot taken (their reads blocked by a table lock): one
    // more past epoch waits a bounded time, then is refused.
    assert_eq!(OLD_TREE_REBUILDS, 2);
    let mut admin = planes.database.admin().await;
    let mut lock = sqlx::Connection::begin(&mut admin).await.unwrap();
    sqlx::query("LOCK TABLE poste.feed_items IN ACCESS EXCLUSIVE MODE").execute(&mut *lock).await.unwrap();
    let blocked: Vec<_> = [1u64, 2]
        .into_iter()
        .map(|epoch| {
            let hub = hub.clone();
            tokio::spawn(async move { hub.proof(PROOF_INCLUSION, epoch, 0, 16).await })
        })
        .collect();
    let deadline = std::time::Instant::now() + WAIT;
    while hub.old_tree_rebuilds() < before + 3 {
        assert!(std::time::Instant::now() < deadline, "rebuilds did not start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let asked = std::time::Instant::now();
    let refused = tokio::time::timeout(WAIT, hub.proof(PROOF_INCLUSION, 3, 0, 16)).await;
    assert_eq!(refused.expect("refused within its wait"), Err(ErrorCode::Unavailable));
    assert!(asked.elapsed() >= Duration::from_millis(OLD_TREE_WAIT_MS));
    assert_eq!(hub.old_tree_rebuilds(), before + 3, "the refused epoch read nothing");
    lock.rollback().await.unwrap();
    for b in blocked {
        assert!(b.await.unwrap().is_ok());
    }
    // A slot is free again: the refused epoch is served.
    hub.proof(PROOF_INCLUSION, 3, 0, 16).await.unwrap();
    assert_eq!(hub.old_tree_rebuilds(), before + 4);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catch_up_reads_pages_and_sends_every_item_once() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let watched = labels(4, 2);
    let other = labels(5, 1)[0];
    let mut expected = Vec::new();
    for i in 0..(CATCH_UP_PAGE + 50) {
        let label = watched[i % 2];
        expected.push((deposit(&planes, &label).await, label));
        if i % 8 == 0 {
            deposit(&planes, &other).await;
        }
    }
    // One query returns at most a page.
    let all: Vec<(WatchEntry, u64)> = watched.iter().map(|l| (WatchEntry::full(l), 0)).collect();
    let page = planes.poste.hub.items_of_entries(&all, 0, u64::MAX >> 1, CATCH_UP_PAGE).await.unwrap();
    assert_eq!(page.len(), CATCH_UP_PAGE);

    let token = subscribe_tokens(&planes, 1).await.remove(0);
    let (mut ws, _) = open_feed(&planes, &token).await;
    ws.send(Message::Binary(message(&[(op::WATCH_ADD, 2, &watch_body(&watched))]))).await.unwrap();
    let got = item_seqs(&sync(&mut ws, 3).await);
    assert_eq!(got, expected, "every watched item once, in order, nothing else");
    planes.cleanup().await;
}

/// An entry removed and added again gets its slot again from the start:
/// no position in the feed is kept per entry (the client deduplicates by
/// sequence number). Each re-add costs the slot's items, bounded by the
/// request rate; what was deposited meanwhile comes with them, and live
/// items still arrive once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watching_a_label_again_sends_its_slot_again() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let label = labels(6, 1)[0];
    let mut stored: Vec<u64> = Vec::new();
    for _ in 0..10 {
        stored.push(deposit(&planes, &label).await);
    }
    let token = subscribe_tokens(&planes, 1).await.remove(0);
    let (mut ws, _) = open_feed(&planes, &token).await;
    let body = watch_body(&[label]);
    ws.send(Message::Binary(message(&[(op::WATCH_ADD, 2, &body)]))).await.unwrap();
    let got: Vec<u64> = item_seqs(&sync(&mut ws, 3).await).iter().map(|i| i.0).collect();
    assert_eq!(got, stored);

    // Removed, then a deposit, then added again: the whole slot, once.
    ws.send(Message::Binary(message(&[(op::WATCH_DEL, 5, &body)]))).await.unwrap();
    sync(&mut ws, 6).await;
    stored.push(deposit(&planes, &label).await);
    ws.send(Message::Binary(message(&[(op::WATCH_SET, 7, &body)]))).await.unwrap();
    let got: Vec<u64> = item_seqs(&sync(&mut ws, 8).await).iter().map(|i| i.0).collect();
    assert_eq!(got, stored);
    // Live items still arrive, once.
    let live = deposit(&planes, &label).await;
    let deadline = std::time::Instant::now() + WAIT;
    let mut seen = 0;
    while seen == 0 {
        let records = next_records(&mut ws).await.expect("open");
        seen += item_seqs(&records).iter().filter(|i| i.0 == live).count();
        assert!(std::time::Instant::now() < deadline, "live item missing");
    }
    let after: Vec<u64> = item_seqs(&sync(&mut ws, 9).await).iter().map(|i| i.0).collect();
    assert!(!after.contains(&live), "the live item came twice");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn global_watch_budget_refuses_beyond_and_is_given_back() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options {
        max_watch_labels_total: 4_096,
        ..Options::default()
    })
    .await;
    let mut tokens = subscribe_tokens(&planes, 2).await.into_iter();
    let (mut a, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    let (mut b, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    for (i, chunk) in labels(7, 4 * WATCH_MAX_ENTRIES).chunks(WATCH_MAX_ENTRIES).enumerate() {
        a.send(Message::Binary(message(&[(op::WATCH_ADD, 10 + i as u64, &watch_body(chunk))]))).await.unwrap();
    }
    assert_eq!(error_code(&sync(&mut a, 20).await), None);
    assert_eq!(planes.poste.watched_labels(), 4_096);

    // The server is full: QUOTA for that request, the connection goes on.
    let one = labels(8, 1);
    b.send(Message::Binary(message(&[(op::WATCH_ADD, 30, &watch_body(&one))]))).await.unwrap();
    let records = sync(&mut b, 31).await;
    let err = records.iter().find(|r| r.0 == op::ERROR).expect("QUOTA");
    assert_eq!(err.1, 30, "the refusal names the request");
    assert_eq!(ErrorBody::decode(&err.2).unwrap().code, ErrorCode::Quota as u16);
    assert_eq!(planes.poste.watched_labels(), 4_096);

    // Entries removed are given back at once; the whole share comes back
    // when the connection closes.
    a.send(Message::Binary(message(&[(op::WATCH_DEL, 40, &watch_body(&labels(7, 8)))]))).await.unwrap();
    sync(&mut a, 41).await;
    assert_eq!(planes.poste.watched_labels(), 4_088);
    a.close(None).await.unwrap();
    let deadline = std::time::Instant::now() + WAIT;
    while planes.poste.watched_labels() != 0 {
        assert!(std::time::Instant::now() < deadline, "budget not given back");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    b.send(Message::Binary(message(&[(op::WATCH_ADD, 50, &watch_body(&one))]))).await.unwrap();
    assert_eq!(error_code(&sync(&mut b, 51).await), None);
    assert_eq!(planes.poste.watched_labels(), 1);
    planes.cleanup().await;
}

/// A watch of raw `(bits, prefix)` pairs, canonical or not.
fn raw_watch(entries: &[(u8, u64)]) -> Vec<u8> {
    let mut body = u16::try_from(entries.len()).unwrap().to_be_bytes().to_vec();
    for (bits, prefix) in entries {
        body.push(*bits);
        body.extend_from_slice(&prefix.to_be_bytes());
    }
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_watch_entries_close_the_connection() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let label = labels(11, 1)[0];
    deposit(&planes, &label).await;
    let head = WatchEntry::full(&label).prefix();
    let cases: Vec<(&str, Vec<u8>, Option<ErrorCode>)> = vec![
        ("bits 0", raw_watch(&[(0, 0)]), None),
        ("bits 65", raw_watch(&[(65, 0)]), None),
        ("a bit set below the prefix", raw_watch(&[(16, head)]), None),
        ("duplicate", raw_watch(&[(64, head), (64, 1), (64, head)]), None),
        ("count above the entries", {
            let mut b = raw_watch(&[(64, head)]);
            b[1] = 2;
            b
        }, None),
        ("trailing byte", {
            let mut b = raw_watch(&[(64, head)]);
            b.push(0);
            b
        }, None),
        // Canonical, but shorter than the served length: half the feed for
        // one bit.
        ("one bit", raw_watch(&[(1, 0)]), Some(ErrorCode::Invalid)),
        ("63 bits", raw_watch(&[(63, head & !1)]), Some(ErrorCode::Invalid)),
        // Just outside the slot-label lengths (17 + 8 to 17 + 30 bits).
        ("24 bits", raw_watch(&[(24, head & (u64::MAX << 40))]), Some(ErrorCode::Invalid)),
        ("48 bits", raw_watch(&[(48, head & (u64::MAX << 16))]), Some(ErrorCode::Invalid)),
    ];
    // One more connection: a WATCH of 1 025 entries, whose length the
    // record header announces above the op's maximum (the builder refuses
    // to write it).
    let needed: usize = cases.iter().map(|c| if c.2.is_some() { 2 } else { 1 }).sum::<usize>() + 1;
    let mut tokens = subscribe_tokens(&planes, u32::try_from(needed).unwrap()).await.into_iter();
    let refusals = || planes.poste.feed_refusals.load(std::sync::atomic::Ordering::Relaxed);
    let before = refusals();
    for (what, body, code) in cases {
        for op_code in [op::WATCH_SET, op::WATCH_ADD] {
            if op_code == op::WATCH_ADD && code.is_none() {
                continue;
            }
            let (mut ws, _) = open_feed(&planes, &tokens.next().unwrap()).await;
            ws.send(Message::Binary(message(&[(op_code, 2, &body)]))).await.unwrap();
            let records = until_close(&mut ws).await;
            assert!(item_seqs(&records).is_empty(), "{what}: an item was sent: {records:?}");
            assert_eq!(error_code(&records), code.map(|c| c as u16), "{what}: {records:?}");
            assert!(!records.iter().any(|r| r.0 == op::GOAWAY), "{what}: GOAWAY for a client fault");
        }
    }
    let over = raw_watch(&(0..1_025u64).map(|i| (64, head ^ (i << 8))).collect::<Vec<_>>());
    assert!(over.len() > WATCH_MAX_LEN);
    let mut frame = vec![op::WATCH_SET, 0, 2];
    let mut len = over.len();
    while len >= 0x80 {
        frame.push(u8::try_from(len & 0x7f).unwrap() | 0x80);
        len >>= 7;
    }
    frame.push(u8::try_from(len).unwrap());
    frame.extend_from_slice(&over);
    frame.resize(16_384, 0);
    let (mut ws, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    ws.send(Message::Binary(frame)).await.unwrap();
    let records = until_close(&mut ws).await;
    assert!(item_seqs(&records).is_empty(), "1 025 entries: an item was sent: {records:?}");
    // Every refusal counted (the counter moves as the session ends).
    let deadline = std::time::Instant::now() + WAIT;
    while refusals() - before < needed as u64 {
        assert!(std::time::Instant::now() < deadline, "{} refusals counted for {needed}", refusals() - before);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(refusals() - before, needed as u64);
    assert_eq!(planes.poste.watched_labels(), 0);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_wakes_only_the_connections_of_its_entry() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    const CONNECTIONS: usize = 12;
    const WATCHERS: usize = 3;
    let shared = labels(12, 1)[0];
    let tokens = subscribe_tokens(&planes, CONNECTIONS as u32).await;
    let mut conns = Vec::new();
    for (i, token) in tokens.iter().take(CONNECTIONS).enumerate() {
        let (mut ws, _) = open_feed(&planes, token).await;
        // Every connection has its own entries; the first three also watch
        // the shared label.
        let mut watched = labels(100 + u32::try_from(i).unwrap(), 50);
        if i < WATCHERS {
            watched.push(shared);
        }
        ws.send(Message::Binary(message(&[(op::WATCH_SET, 2, &watch_body(&watched))]))).await.unwrap();
        assert_eq!(error_code(&sync(&mut ws, 3).await), None);
        conns.push(ws);
    }
    let index = &planes.poste.hub.watch;
    assert_eq!(index.connections(), CONNECTIONS);
    assert_eq!(index.distinct_entries(), CONNECTIONS * 50 + 1);
    let routed = index.routed();
    let seq = deposit(&planes, &shared).await;
    assert_eq!(index.routed() - routed, WATCHERS as u64, "one routing per watching connection");
    let nobody = labels(13, 1)[0];
    deposit(&planes, &nobody).await;
    assert_eq!(index.routed() - routed, WATCHERS as u64, "an unwatched item reaches no connection");
    for (i, ws) in conns.iter_mut().enumerate() {
        let got: Vec<u64> = item_seqs(&sync(ws, 4).await).iter().map(|i| i.0).collect();
        if i < WATCHERS {
            assert_eq!(got, vec![seq], "watcher {i}");
        } else {
            assert!(got.is_empty(), "connection {i} received {got:?}");
        }
    }
    for ws in &mut conns {
        ws.close(None).await.unwrap();
    }
    let deadline = std::time::Instant::now() + WAIT;
    while index.connections() != 0 || index.distinct_entries() != 0 {
        assert!(std::time::Instant::now() < deadline, "index not emptied when connections closed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    planes.cleanup().await;
}

/// Sends messages of padding only (no record) until the server closes the
/// connection; false when 4 000 of them, then 10 s, did not close it.
async fn closed_by_padding(ws: &mut NativeWs) -> bool {
    let padding = MessageBuilder::cover(TIERS[0]).unwrap();
    for _ in 0..4_000 {
        if ws.send(Message::Binary(padding.clone())).await.is_err() {
            return true;
        }
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => return false,
            Ok(None | Some(Err(_) | Ok(Message::Close(_)))) => return true,
            Ok(Some(Ok(_))) => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn padding_only_messages_spend_the_feed_request_rate() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options { channel_root: Some([9; 32]), ..Options::default() }).await;
    let mut tokens = subscribe_tokens(&planes, 2).await.into_iter();
    let (mut ws, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    assert!(closed_by_padding(&mut ws).await, "a padding flood held a feed connection");

    // The public channel log is read over the same endpoint.
    let mut ws = raw_connect(&format!("{}/v2/poste/feed", planes.ws_base), None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Poste).unwrap())).await.unwrap();
    next_records(&mut ws).await.expect("WELCOME");
    let mut body = [0u8; SUBSCRIBE_LEN];
    Subscribe { feed_id: 2, mode: SUBSCRIBE_CHANNEL, slot: 0, from_seq: 0, token: &tokens.next().unwrap() }.encode(&mut body).unwrap();
    ws.send(Message::Binary(message(&[(op::SUBSCRIBE, 1, &body)]))).await.unwrap();
    let (mut ws, _) = subscribed(ws).await;
    assert!(closed_by_padding(&mut ws).await, "a padding flood held a channel reader");
    planes.cleanup().await;
}

/// A deposit straight into the hub through the Poste's admission (slot
/// window, bucket rate, global rate), with a fixed id.
async fn admitted(planes: &Planes, id: [u8; 16], label: &Label) -> Result<u64, (ErrorCode, u32)> {
    let generation = qxp_core::kdf::random::<32>().unwrap();
    let envelope = vec![7u8; ENVELOPE_LEN];
    let mut digest = [0u8; 32];
    digest[..16].copy_from_slice(&id);
    let req = DepositReq {
        id: &id,
        label,
        envelope: &envelope,
        generation_id: &generation,
        digest,
        nonce: qxp_core::kdf::random::<32>().unwrap(),
        token_day: qxp_planes::today(),
    };
    planes.poste.hub.deposit(&req, || planes.poste.admit_deposit(label, 0)).await
}

/// The Poste takes a deposit only for the current slot, the next one in
/// the window before it starts, or the one before until its window ends
/// (`WRONG_SLOT`, counted). A retried deposit committed in an earlier slot
/// still gets its sequence number: the idempotency lookup comes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retried_deposit_committed_in_the_previous_slot_keeps_its_seq() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let now = planes.slot_now();
    let id = [1u8; 16];
    let seq = admitted(&planes, id, &labels_of_slot(now, 31, 1)[0]).await.unwrap();
    let before = planes.poste.deposit_slot_refusals.load(std::sync::atomic::Ordering::Relaxed);
    for slot in [now - 3, now + 2] {
        let refused = admitted(&planes, qxp_core::kdf::random::<16>().unwrap(), &labels_of_slot(slot, 32, 1)[0]).await;
        assert_eq!(refused, Err((ErrorCode::WrongSlot, 0)), "slot {slot}");
    }
    assert_eq!(planes.poste.deposit_slot_refusals.load(std::sync::atomic::Ordering::Relaxed) - before, 2);
    // The same deposit (same id and digest) asked again with a label the
    // window no longer takes: its committed sequence number.
    assert_eq!(admitted(&planes, id, &labels_of_slot(now - 3, 31, 1)[0]).await, Ok(seq));
    planes.cleanup().await;
}

/// F1: junk deposits into one bucket
/// at the global rate are capped at the bucket's burst, the refusals are
/// counted, and another bucket is not disturbed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_junk_flood_into_one_bucket_is_capped_and_counted() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let now = planes.slot_now();
    // Same slot, class and tag (the first 17 + 14 bits), different rest.
    let victim = labels_of_slot(now, 41, 1)[0];
    let started = std::time::Instant::now();
    let mut stored = 0u32;
    let mut refused = 0u32;
    for i in 0..400u16 {
        let mut label = victim;
        label[8..10].copy_from_slice(&i.to_be_bytes());
        match admitted(&planes, qxp_core::kdf::random::<16>().unwrap(), &label).await {
            Ok(_) => stored += 1,
            Err((code, wait)) => {
                assert_eq!(code, ErrorCode::Quota);
                assert!(wait > 0);
                refused += 1;
            }
        }
    }
    let (rate, burst) = qxp_planes::limits::SMALL_BUCKET_RATE;
    let allowed = burst + rate * u32::try_from(started.elapsed().as_secs()).unwrap() + 1;
    assert!(stored <= allowed && stored >= burst, "{stored} stored, {allowed} allowed");
    assert_eq!(u64::from(refused), planes.poste.bucket_refusals.load(std::sync::atomic::Ordering::Relaxed));
    // Another bucket goes through at once.
    let mut other = victim;
    other[3] ^= 0x80;
    admitted(&planes, qxp_core::kdf::random::<16>().unwrap(), &other).await.unwrap();
    planes.cleanup().await;
}

/// A stopping server sends every feed connection `GOAWAY` (no token: a
/// later connection presents nothing from this one) with a retry hint
/// spread below `STOP_SPREAD_MS`, and they close.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopping_server_sends_every_feed_goaway() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let tokens = subscribe_tokens(&planes, 4).await;
    let label = labels(12, 1)[0];
    let mut feeds = Vec::new();
    for token in &tokens[..3] {
        let (mut ws, _) = open_feed(&planes, token).await;
        ws.send(Message::Binary(message(&[(op::WATCH_ADD, 2, &watch_body(&[label]))]))).await.unwrap();
        sync(&mut ws, 3).await;
        feeds.push(ws);
    }
    assert_eq!(planes.poste.stop_feeds(WAIT).await, 0, "feed connections left open");
    for mut ws in feeds {
        let records = until_close(&mut ws).await;
        let goaway = records.iter().find(|r| r.0 == op::GOAWAY).unwrap_or_else(|| panic!("no GOAWAY: {records:?}"));
        assert_eq!(goaway.2.len(), 6, "reason and retry time only");
        let goaway = Goaway::decode(&goaway.2).unwrap();
        assert_eq!(goaway.reason, ErrorCode::Unavailable as u16);
        assert!(u64::from(goaway.retry_after_ms) < qxp_planes::poste::subscriber::STOP_SPREAD_MS);
    }
    // A connection that subscribes once the stop has begun is told too.
    let (mut ws, _) = open_feed(&planes, &tokens[3]).await;
    let records = until_close(&mut ws).await;
    assert!(records.iter().any(|r| r.0 == op::GOAWAY), "no GOAWAY after the stop: {records:?}");
    planes.cleanup().await;
}

/// A client told to go away by a stopping server opens no feed connection
/// before the hint (drawn below `STOP_SPREAD_MS`, plus the client's quarter
/// of jitter) has passed, then comes back. The exact hint stays inside the
/// client; `goaway_wait` is checked against it in qxp-core. The first
/// attempt comes right after the `GOAWAY`: only a hint of a few
/// milliseconds (about 1 draw in 2 000) would let it through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_told_to_go_away_waits_the_hint_before_it_reconnects() {
    use qxp_core::client::feedconn::FeedStatus;
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut feed = carol.connect_feed().await.unwrap();
    // Settled first: a GOAWAY that comes while the client writes its first
    // requests is lost with the write that fails on the closed socket.
    assert_eq!(carol.sync_feed(&mut feed, 500).await.unwrap(), FeedStatus::Continue);
    let poste = planes.poste.clone();
    let stopped = tokio::spawn(async move { poste.stop_feeds(WAIT).await });
    let deadline = std::time::Instant::now() + WAIT;
    while carol.sync_feed(&mut feed, 200).await.unwrap() != FeedStatus::Reconnect {
        assert!(std::time::Instant::now() < deadline, "no GOAWAY");
    }
    let told = std::time::Instant::now();
    let opened = planes.proxy.opened("/v2/poste/feed");
    let at_once = carol.connect_feed().await;
    assert!(
        matches!(at_once, Err(qxp_core::CoreError::Remote(c)) if c == ErrorCode::Quota as u16),
        "reconnected at once: {:?} {:?}",
        at_once.err(),
        carol.diagnostics().feed_counts
    );
    assert_eq!(planes.proxy.opened("/v2/poste/feed"), opened);
    feed.close().await;
    assert_eq!(stopped.await.unwrap(), 0);
    let bound = qxp_planes::poste::subscriber::STOP_SPREAD_MS * 5 / 4 + 1_000;
    loop {
        let attempt = carol.connect_feed().await;
        let elapsed = u64::try_from(told.elapsed().as_millis()).unwrap();
        if planes.proxy.opened("/v2/poste/feed") != opened {
            attempt.unwrap();
            break;
        }
        assert!(
            matches!(attempt, Err(qxp_core::CoreError::Remote(c)) if c == ErrorCode::Quota as u16),
            "{:?}",
            attempt.err()
        );
        assert!(elapsed <= bound, "still waiting {elapsed} ms, past every hint");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_waiting_for_a_database_connection_does_not_block_the_feed() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options::default()).await;
    let mut held = Vec::new();
    for _ in 0..16 {
        held.push(planes.poste.hub.pool().acquire().await.unwrap());
    }

    let hub = planes.poste.hub.clone();
    let deposit = tokio::spawn(async move {
        let envelope = vec![91; ENVELOPE_LEN];
        let req = DepositReq {
            id: &[91; 16],
            label: &[91; LABEL_LEN],
            envelope: &envelope,
            generation_id: &[91; 32],
            digest: [91; 32],
            nonce: [91; 32],
            token_day: qxp_planes::today(),
        };
        hub.deposit(&req, || Ok(())).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let snapshot = tokio::time::timeout(Duration::from_millis(500), planes.poste.hub.snapshot()).await;
    assert!(snapshot.is_ok(), "a deposit waiting for PostgreSQL held the feed lock");

    drop(held);
    let answer = tokio::time::timeout(WAIT, deposit).await.unwrap().unwrap();
    assert!(answer.is_ok(), "deposit after releasing the pool: {answer:?}");
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_database_refuses_deposits_in_bounded_time() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let timeout_ms = 1_000;
    let planes = Planes::start(Options {
        db_statement_timeout_ms: timeout_ms,
        ..Options::default()
    })
    .await;
    let tokens = subscribe_tokens(&planes, 1).await;
    let (mut feed, _) = open_feed(&planes, &tokens[0]).await;
    sync(&mut feed, 2).await;

    // Every deposit spends a token: hold the table of spent tokens.
    let mut admin = planes.database.admin().await;
    sqlx::query("BEGIN").execute(&mut admin).await.unwrap();
    sqlx::query("LOCK TABLE poste.spent_tokens IN ACCESS EXCLUSIVE MODE").execute(&mut admin).await.unwrap();
    let shed = planes.poste.hub.deposits_shed();
    let started = std::time::Instant::now();
    let n = 24u8;
    let tries = (0..n).map(|i| {
        let planes = &planes;
        async move {
            let envelope = vec![i; ENVELOPE_LEN];
            let req = DepositReq {
                id: &[i; 16],
                label: &[i; LABEL_LEN],
                envelope: &envelope,
                generation_id: &[i; 32],
                digest: [i; 32],
                nonce: [i; 32],
                token_day: qxp_planes::today(),
            };
            planes.poste.hub.deposit(&req, || Ok(())).await
        }
    });
    let (answers, pong) = tokio::join!(futures::future::join_all(tries), async {
        // The feed connection is served while deposits wait.
        let t = std::time::Instant::now();
        sync(&mut feed, 3).await;
        t.elapsed()
    });
    let elapsed = started.elapsed();
    for (i, a) in answers.iter().enumerate() {
        assert_eq!(a.as_ref().err().map(|e| e.0), Some(ErrorCode::Unavailable), "deposit {i}: {a:?}");
    }
    // At most two deposits reach the database (each cut by the statement
    // timeout) before the others' lock wait ends; nobody waits for all.
    let bound = Duration::from_millis(DEPOSIT_LOCK_WAIT_MS + 2 * timeout_ms + 2_000);
    assert!(elapsed < bound, "{n} deposits answered in {elapsed:?}");
    assert!(pong < Duration::from_secs(1), "feed connection waited {pong:?}");
    let refused = planes.poste.hub.deposits_shed() - shed;
    assert!(refused >= u64::from(n) - 3, "{refused} deposits counted as shed");
    sqlx::query("COMMIT").execute(&mut admin).await.unwrap();
    // The database is back: deposits go through again.
    deposit(&planes, &labels(13, 1)[0]).await;
    planes.cleanup().await;
}

/// The cosignatures of missed finals are asked only on a
/// catch-up connection, which already shows the slots its client missed,
/// in one request for an epoch window. A live connection that asks is
/// closed and counted, and gets none; a catch-up connection gets those of
/// every rotated epoch of the window (the server's own witness, one each),
/// the last flagged `END`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn final_cosignatures_are_served_on_a_catch_up_connection_only() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let planes = Planes::start(Options { epoch_max_items: 16, ..Options::default() }).await;
    fill_epochs(&planes, 3).await;
    let current = planes.poste.hub.snapshot().await.epoch;
    let request = qxp_wire::body::FeedCosignaturesGet { feed_id: 1, epoch: current - 1, window: 4 }.encode();
    let mut tokens = subscribe_tokens(&planes, 2).await.into_iter();
    let refusals = || planes.poste.feed_refusals.load(std::sync::atomic::Ordering::Relaxed);
    let before = refusals();

    let (mut live, _) = open_feed(&planes, &tokens.next().unwrap()).await;
    live.send(Message::Binary(message(&[(op::FEED_COSIGNATURES_GET, 2, &request)]))).await.unwrap();
    let records = until_close(&mut live).await;
    assert!(!records.iter().any(|r| r.0 == op::FEED_COSIGNATURE), "{records:?}");
    let deadline = std::time::Instant::now() + WAIT;
    while refusals() == before {
        assert!(std::time::Instant::now() < deadline, "the refusal is not counted");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let slot = planes.slot_now();
    let (mut catch_up, _) = subscribed(subscribe_in(&planes, &tokens.next().unwrap(), slot, SUBSCRIBE_CATCH_UP).await).await;
    catch_up.send(Message::Binary(message(&[(op::FEED_COSIGNATURES_GET, 2, &request)]))).await.unwrap();
    let answer = until_end(&mut catch_up, 2).await;
    let cosigned: Vec<u64> = answer
        .iter()
        .filter(|r| r.0 == op::FEED_COSIGNATURE)
        .map(|r| qxp_wire::body::FeedCosignature::decode(&r.3).unwrap().epoch)
        .collect();
    assert_eq!(cosigned, (0..current).collect::<Vec<_>>(), "one cosignature of each rotated final: {answer:?}");
    assert_eq!(refusals(), before + 1);
    planes.cleanup().await;
}

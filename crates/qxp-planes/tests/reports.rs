//! Reports to the server's admins: sealed for each admin device, sent
//! alone a while after Send, stored once, and erased with their readers.
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;
use common::reports as sealed;

use common::{NativePlatform, Options, Planes};
use qxp_core::client::reports::{Delay, DELAY_MS};
use qxp_core::client::Client;
use qxp_core::report::{Report, ReportKind, ReportPlace, ReportReason};
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_planes::{now_ms, today};
use qxp_wire::body::{ErrorCode, ReportAck, ReportKeys, REPORT_KEY_LEN};
use qxp_wire::op;
use sealed::{poste_rpc, request, send, threat, Reader};

const RPC: &str = "/v2/poste/rpc";

async fn person(planes: &Planes, login: &str) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long password", "U").await.unwrap();
    c
}

fn bug() -> Report {
    Report {
        kind: ReportKind::Bug,
        reason: ReportReason::None,
        place: ReportPlace::None,
        name: String::new(),
        at_name: String::new(),
        messages: Vec::new(),
        words: "The camera stays black".into(),
        diagnostics: "QxChat 1.0.0".into(),
        ..threat()
    }
}

async fn stored(planes: &Planes) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM sealed_reports").fetch_one(&mut planes.poste_db().await).await.unwrap()
}

/// Makes the reports of `c` due and lets it work.
async fn send_due(c: &mut Client) {
    assert!(c.overdue_now("reports"));
    c.maintenance().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_leaves_alone_later_and_only_admins_read_it() {
    let planes = Planes::start(Options::default()).await;
    let (a, b) = (Reader::join(&planes).await, Reader::join(&planes).await);
    let mut c = person(&planes, "reporter").await;

    let sent_at = now_ms();
    let number = c.queue_report(threat()).unwrap();
    let first = c.pending_reports().remove(0);
    let (waiting, at) = (first.report, first.send_at);
    assert_eq!((first.failures, first.reason), (0, None));
    assert_eq!((waiting.number, waiting.words.as_str()), (number, "He writes to my sister too"));
    assert!((sent_at + DELAY_MS.0 - 2_000..=sent_at + DELAY_MS.1 + 2_000).contains(&at), "{} ms", at - sent_at);
    // Nothing leaves at Send.
    let opened = planes.proxy.opened(RPC);
    c.maintenance().await.unwrap();
    assert_eq!((planes.proxy.opened(RPC), stored(&planes).await), (opened, 0));
    assert!(c.next_maintenance_at().unwrap() <= at);

    // It survives a restart and takes a connection of its own.
    let saved = c.export_state().unwrap();
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    send_due(&mut c).await;
    assert_eq!((planes.proxy.opened(RPC), c.pending_reports().len()), (opened + 1, 0));
    assert_eq!(c.report_readers(), Some(2));
    let expected = Report { number, ..threat() };
    assert_eq!(a.read(&planes).await, std::slice::from_ref(&expected));
    assert_eq!(b.read(&planes).await, [expected]);
    // Neither opens the other's copy.
    let page = planes.poste.report_page(&a.id, None, 30).await.unwrap();
    let (one, day) = (&page.reports[0], today());
    assert!(b.key.open(&one.part, &one.list, &sealed::server(&planes)).is_err());
    assert_eq!((page.waiting, one.day, one.last_day, one.done), (1, day, day + 30, false));
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bug_never_takes_the_last_report_of_the_day() {
    let planes = Planes::start(Options::default()).await;
    let mut c = person(&planes, "bugs").await;
    assert_eq!(c.token_count(Context::Report), 2);
    // Not as it was shown: refused, and nothing is taken.
    let hidden = Report { words: "to\u{202e}day".into(), ..threat() };
    assert_eq!(c.queue_report(hidden).unwrap_err(), CoreError::Invalid);
    let first = c.queue_report(bug()).unwrap();
    assert_eq!(c.queue_report(bug()).unwrap_err(), CoreError::NoToken, "the last one is kept for a threat");
    let threat_number = c.queue_report(threat()).unwrap();
    assert_eq!(c.queue_report(threat()).unwrap_err(), CoreError::NoToken);
    // Withdrawn before it left: its token serves again.
    assert!(c.cancel_report(&first).unwrap());
    assert_eq!(c.cancel_report(&first).unwrap_err(), CoreError::NotFound);
    assert_eq!(c.token_count(Context::Report), 1);
    assert_eq!(c.pending_reports()[0].report.number, threat_number);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_without_readers_waits_and_is_not_lost() {
    let planes = Planes::start(Options::default()).await;
    let mut c = person(&planes, "early").await;
    c.queue_report(threat()).unwrap();
    send_due(&mut c).await;
    assert_eq!((c.report_readers(), c.pending_reports().len(), stored(&planes).await), (Some(0), 1, 0));
    assert!(c.pending_reports()[0].send_at > now_ms() + DELAY_MS.0 - 5_000, "tried again later, not at once");
    let said = |c: &Client| (c.pending_reports()[0].failures, c.pending_reports()[0].reason);
    assert_eq!(said(&c), (1, Some(Delay::Nobody)));

    // Known today: another one is refused at once, and takes nothing.
    let held = c.token_count(Context::Report);
    assert_eq!(c.queue_report(threat()).unwrap_err(), CoreError::Conflict("nobody reads reports"));
    assert_eq!(c.token_count(Context::Report), held);

    // The server is full: the sealed request is kept.
    let a = Reader::join(&planes).await;
    let mut db = planes.poste_db().await;
    sqlx::query("INSERT INTO sealed_reports (day, digest, list) SELECT $1, decode(lpad(to_hex(n), 64, '0'), 'hex'), decode(repeat('00', 32), 'hex') FROM generate_series(1, 10000) n")
        .bind(i32::try_from(today()).unwrap())
        .execute(&mut db)
        .await
        .unwrap();
    send_due(&mut c).await;
    assert_eq!((c.pending_reports().len(), stored(&planes).await), (1, 10_000));
    assert_eq!(said(&c), (2, Some(Delay::Full)));
    sqlx::query("DELETE FROM sealed_reports").execute(&mut db).await.unwrap();
    // The readers changed since it was sealed: sealed again, sent.
    let b = Reader::join(&planes).await;
    send_due(&mut c).await;
    assert_eq!(c.pending_reports().len(), 0);
    assert_eq!((a.read(&planes).await.len(), b.read(&planes).await.len()), (1, 1));
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_token_is_replaced_and_the_report_still_leaves() {
    let planes = Planes::start(Options::default()).await;
    let a = Reader::join(&planes).await;
    let mut c = person(&planes, "spent").await;
    let token = c.state().tokens.iter().find(|t| t.context == Context::Report.code()).unwrap().token.clone();
    // Its token was spent, as when a crash lost what had been sent.
    assert_eq!(send(&planes, &request(&planes, &token, &[a.key.public()], &threat())).await.unwrap(), ReportAck::Kept);
    let number = c.queue_report(threat()).unwrap();
    send_due(&mut c).await;
    assert_eq!((c.pending_reports().len(), stored(&planes).await), (1, 1));
    // The server has seen it: withdrawing it cannot say it never left.
    let mut withdrawn = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&c.export_state().unwrap())).unwrap();
    assert!(!withdrawn.cancel_report(&number).unwrap());
    send_due(&mut c).await;
    assert_eq!(c.pending_reports().len(), 0);
    assert_eq!(a.read(&planes).await[0].number, number);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_is_spent_only_when_the_report_is_kept() {
    let planes = Planes::start(Options::default()).await;
    let c = person(&planes, "raw").await;
    let tokens = |context: Context| -> Vec<Vec<u8>> {
        c.state().tokens.iter().filter(|t| t.context == context.code()).map(|t| t.token.clone()).collect()
    };
    let (mine, other) = (tokens(Context::Report), tokens(Context::Deposit));
    let stranger = Reader::of(&qxp_core::sig::MlDsa65Key::generate().unwrap());
    let refused = |r: Result<ReportAck, CoreError>, code: ErrorCode| assert_eq!(r.unwrap_err(), CoreError::Remote(code as u16));

    let early = request(&planes, &mine[0], &[stranger.key.public()], &threat());
    assert_eq!(send(&planes, &early).await.unwrap(), ReportAck::Nobody);
    let (a, b) = (Reader::join(&planes).await, Reader::join(&planes).await);
    let keys: [&[u8]; 2] = [a.key.public(), b.key.public()];
    // For somebody else, in another order, or for one of the two.
    for wrong in [&[&stranger.key.public()[..]][..], &[keys[1], keys[0]], &keys[..1]] {
        assert_eq!(send(&planes, &request(&planes, &mine[0], wrong, &threat())).await.unwrap(), ReportAck::ListChanged);
    }
    // The right list hash with a copy missing.
    let good = request(&planes, &mine[0], &keys, &threat());
    let mut short = good[..good.len() - qxp_wire::body::REPORT_PART_LEN].to_vec();
    short[qxp_wire::body::REPORT_HEAD_LEN - 1] = 1;
    assert_eq!(send(&planes, &short).await.unwrap(), ReportAck::ListChanged);
    // A token of a common action, or a forged one.
    refused(send(&planes, &request(&planes, &other[0], &keys, &threat())).await, ErrorCode::Unauthorized);
    refused(send(&planes, &request(&planes, &[7; 354], &keys, &threat())).await, ErrorCode::Unauthorized);
    assert_eq!(stored(&planes).await, 0);

    // The same request twice at once, then once more: one report.
    let (x, y) = tokio::join!(send(&planes, &good), send(&planes, &good));
    assert_eq!((x.unwrap(), y.unwrap(), send(&planes, &good).await.unwrap()), (ReportAck::Kept, ReportAck::Kept, ReportAck::Kept));
    assert_eq!(stored(&planes).await, 1);
    refused(send(&planes, &request(&planes, &mine[0], &keys, &threat())).await, ErrorCode::DoubleSpend);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_bad_admin_key_does_not_block_reports() {
    let planes = Planes::start(Options::default()).await;
    let bad = vec![0xff; REPORT_KEY_LEN];
    for key in [&bad[..], &bad[1..], &[]] {
        assert_eq!(planes.poste.set_report_reader(&[1; 32], key).await.unwrap(), None);
    }
    // One is met all the same, first in the list.
    sqlx::query("INSERT INTO report_readers (admin, key) VALUES ($1, $2)")
        .bind(&[1u8; 32][..])
        .bind(&bad)
        .execute(&mut planes.poste_db().await)
        .await
        .unwrap();
    let a = Reader::join(&planes).await;
    let mut c = person(&planes, "badkey").await;
    let number = c.queue_report(threat()).unwrap();
    send_due(&mut c).await;
    assert_eq!(c.pending_reports().len(), 0);
    assert_eq!(a.read(&planes).await, [Report { number, ..threat() }]);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_belong_to_their_reader_and_leave_with_it() {
    let planes = Planes::start(Options::default()).await;
    let (a, b) = (Reader::join(&planes).await, Reader::join(&planes).await);
    let c = person(&planes, "life").await;
    let tokens: Vec<Vec<u8>> = c.state().tokens.iter().filter(|t| t.context == Context::Report.code()).map(|t| t.token.clone()).collect();
    for token in &tokens {
        assert_eq!(send(&planes, &request(&planes, token, &[a.key.public(), b.key.public()], &threat())).await.unwrap(), ReportAck::Kept);
    }
    let poste = &planes.poste;
    let ids: Vec<u64> = poste.report_page(&a.id, None, 30).await.unwrap().reports.iter().map(|r| r.id).collect();
    assert!(ids.len() == 2 && ids[0] > ids[1], "newest first");
    let older = poste.report_page(&a.id, Some(ids[0]), 30).await.unwrap();
    assert_eq!((older.reports.len(), older.reports[0].id), (1, ids[1]));

    // "Done" and erasing touch the asker's copy only.
    assert!(poste.mark_report(&a.id, ids[0], true).await.unwrap());
    assert!(!poste.mark_report(&[9; 32], ids[0], true).await.unwrap() && !poste.erase_report(&[9; 32], ids[0]).await.unwrap());
    let (of_a, of_b) = (poste.reports_waiting(&a.id).await.unwrap(), poste.reports_waiting(&b.id).await.unwrap());
    assert_eq!((of_a.count, of_a.newest, of_a.since_day), (1, ids[1], today()));
    assert_eq!((of_b.count, of_b.newest), (2, ids[0]));
    assert!(poste.erase_report(&a.id, ids[0]).await.unwrap());
    assert_eq!((a.read(&planes).await.len(), b.read(&planes).await.len(), stored(&planes).await), (1, 2, 2));

    // A removed admin's copies are erased; the others keep theirs.
    assert_eq!(poste.keep_report_readers(&[a.id]).await.unwrap(), 1);
    assert_eq!((a.read(&planes).await.len(), b.read(&planes).await.len(), stored(&planes).await), (1, 0, 1));
    // Day 30 is kept, the day after is not, whatever was marked: erased by
    // the Poste itself, on a server without admins too, and with it a
    // clear report of an older server.
    const DAY_MS: u64 = 86_400_000;
    let mut db = planes.poste_db().await;
    sqlx::query("INSERT INTO reports (hour, category, content) VALUES ($1, 1, 'clear')")
        .bind(i64::from(today()) * 24)
        .execute(&mut db)
        .await
        .unwrap();
    let clear = "SELECT count(*) FROM reports";
    // Day by day, so that the purge clock follows the date.
    for day in 1..=30 {
        poste.hub.purge_at(now_ms() + day * DAY_MS).await.unwrap();
    }
    assert_eq!((stored(&planes).await, sqlx::query_scalar::<_, i64>(clear).fetch_one(&mut db).await.unwrap()), (1, 1));
    poste.hub.purge_at(now_ms() + 31 * DAY_MS).await.unwrap();
    assert_eq!((stored(&planes).await, sqlx::query_scalar::<_, i64>(clear).fetch_one(&mut db).await.unwrap()), (0, 0));

    // At most ten readers, in the order they came.
    for n in 0..11u8 {
        assert_eq!(poste.set_report_reader(&[100 + n; 32], b.key.public()).await.unwrap(), Some(true));
        assert_eq!(poste.set_report_reader(&[100 + n; 32], b.key.public()).await.unwrap(), Some(false));
    }
    let mut rpc = poste_rpc(&planes).await;
    let answer = rpc.call(op::REPORT_KEYS, &[]).await.unwrap();
    let keys: Vec<&[u8]> = ReportKeys::decode(&answer.body).unwrap().iter().collect();
    assert_eq!((keys.len(), keys[0]), (10, &a.key.public()[..]));
    assert_eq!(rpc.call(op::REPORT_KEYS, &[0]).await.unwrap_err(), CoreError::Remote(ErrorCode::Invalid as u16));
    rpc.close().await;
    planes.cleanup().await;
}

/// One person who sends with a spent token, as often as they like, takes
/// nothing from the rate everybody shares.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spent_token_does_not_block_the_reports_of_others() {
    let planes = Planes::start(Options::default()).await;
    let a = Reader::join(&planes).await;
    let (flooder, other) = (person(&planes, "flooder").await, person(&planes, "other").await);
    let token = |c: &Client| c.state().tokens.iter().find(|t| t.context == Context::Report.code()).unwrap().token.clone();
    let spent = request(&planes, &token(&flooder), &[a.key.public()], &threat());
    let threatened = request(&planes, &token(&other), &[a.key.public()], &threat());
    assert_eq!(send(&planes, &spent).await.unwrap(), ReportAck::Kept);

    let mut answers = Vec::new();
    let mut body = spent;
    // Over the burst of 60, and under the requests one connection may make.
    for _ in 0..7 {
        let mut rpc = poste_rpc(&planes).await;
        for _ in 0..10 {
            // Another body each time: the server cannot tell a sealed copy
            // from random bytes.
            let last = body.len() - 1 - answers.len();
            body[last] ^= 1;
            answers.push(rpc.call(op::REPORT, &body).await.err());
        }
        rpc.close().await;
    }
    assert_eq!(send(&planes, &threatened).await.unwrap(), ReportAck::Kept, "blocked by somebody else's spent token");
    assert!(answers.iter().all(|e| *e == Some(CoreError::Remote(ErrorCode::DoubleSpend as u16))), "{answers:?}");
    planes.cleanup().await;
}

/// Reports have their own cap: a store filled with files refuses none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_leave_room_for_reports() {
    let planes = Planes::start(Options { store_max_bytes: 1_000, ..Options::default() }).await;
    let a = Reader::join(&planes).await;
    let c = person(&planes, "room").await;
    let tokens: Vec<Vec<u8>> = c.state().tokens.iter().filter(|t| t.context == Context::Report.code()).map(|t| t.token.clone()).collect();
    sqlx::query("INSERT INTO sealed_reports (day, digest, list) SELECT $1, decode(lpad(to_hex(n), 64, '0'), 'hex'), decode(repeat('00', 32), 'hex') FROM generate_series(1, 9999) n")
        .bind(i32::try_from(today()).unwrap())
        .execute(&mut planes.poste_db().await)
        .await
        .unwrap();
    // The last place, then none: "full" spends no token.
    let ask = |token: &[u8]| request(&planes, token, &[a.key.public()], &threat());
    assert_eq!(send(&planes, &ask(&tokens[0])).await.unwrap(), ReportAck::Kept);
    for _ in 0..2 {
        assert_eq!(send(&planes, &ask(&tokens[1])).await.unwrap(), ReportAck::Full);
    }
    planes.cleanup().await;
}

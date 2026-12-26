//! Rare actions (creating a channel, sending a report) are paid with
//! tokens drawn on the logged-in connection, under a hard cap a day. What
//! a device asks for must not depend on what it spent, or the Guichet
//! reads the count of these actions beside the account.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{NativePlatform, Options, Planes};
use qxp_core::client::Client;
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_planes::today;
use sqlx::Row;

const GUICHET: &str = "/v2/guichet";

fn client(planes: &Planes) -> Client {
    Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap()
}

/// Accounts are numbered in the order they registered.
async fn newest_account(planes: &Planes) -> i64 {
    sqlx::query("SELECT max(id) AS id FROM accounts").fetch_one(&mut planes.guichet_db().await).await.unwrap().get("id")
}

/// Contexts issued under a hard cap a day.
fn capped() -> Vec<Context> {
    Context::ALL.into_iter().filter(|c| c.per_device_day().is_some()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capped_request_is_the_same_whatever_was_spent() {
    let planes = Planes::start(Options::default()).await;
    for context in capped() {
        let mut seen = Vec::new();
        for spent in 0..=2 {
            let mut c = client(&planes);
            c.register(&format!("{}{spent}", context.name()), "a long password", "U").await.unwrap();
            let account = newest_account(&planes).await;
            for _ in 0..spent {
                c.take_token(context).await.unwrap();
            }
            // The daily request for tomorrow, and whatever today's use
            // made due.
            assert!(c.overdue_now("refill"));
            c.maintenance().await.unwrap();
            c.maintenance().await.unwrap();
            let asked = [today(), today() + 1].map(|day| planes.guichet.issued_tokens(account, context.code(), day));
            seen.push((spent, asked));
            // Spending the rest neither asks again nor wakes the device.
            let (opened, due) = (planes.proxy.opened(GUICHET), c.next_maintenance_at());
            while c.take_token(context).await.is_ok() {}
            assert_eq!(c.take_token(context).await.unwrap_err(), CoreError::NoToken);
            c.maintenance().await.unwrap();
            assert_eq!((planes.proxy.opened(GUICHET), c.next_maintenance_at()), (opened, due), "{} asked again", context.name());
        }
        assert!(seen.iter().all(|(_, asked)| *asked == [2, 2]), "{}: asked for today and tomorrow by use: {seen:?}", context.name());
    }
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_devices_of_an_account_get_capped_tokens_and_a_fifth_no_error() {
    let planes = Planes::start(Options::default()).await;
    let mut first = client(&planes);
    first.register("shared", "a long password", "U").await.unwrap();
    let mut others = Vec::new();
    for _ in 0..4 {
        let mut c = client(&planes);
        c.login("shared", "a long password").await.unwrap();
        assert_eq!(c.diagnostics().login_refill_failures, 0);
        others.push(c);
    }
    for context in capped() {
        let held: Vec<usize> = std::iter::once(&first).chain(&others).map(|c| c.token_count(context)).collect();
        assert_eq!(held, [2, 2, 2, 2, 0], "{}", context.name());
    }
    planes.cleanup().await;
}

/// A session proven again, or a restart, asks for nothing twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_does_not_ask_again() {
    let planes = Planes::start(Options::default()).await;
    let mut c = client(&planes);
    c.register("again", "a long password", "U").await.unwrap();
    let account = newest_account(&planes).await;
    while c.take_token(Context::ChannelCreate).await.is_ok() {}
    let saved = c.export_state().unwrap();
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&saved)).unwrap();
    assert!(c.overdue_now("refill"));
    c.maintenance().await.unwrap();
    assert_eq!(planes.guichet.issued_tokens(account, Context::ChannelCreate.code(), today()), 2);
    assert_eq!(planes.guichet.issued_tokens(account, Context::ChannelCreate.code(), today() + 1), 2);
    planes.cleanup().await;
}

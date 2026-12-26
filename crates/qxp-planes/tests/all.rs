//! The one test program of qxp-planes (`autotests = false` in Cargo.toml):
//! one link instead of one per file. Every `tests/*.rs` is a module here, so a
//! test is named `file::test`; `every_test_file_is_in_the_list` fails when a
//! file is missing. A new file needs its two lines below, in order.

// `group_engine` is a module of two files; the guard test unwraps.
#![allow(clippy::duplicate_mod, clippy::unwrap_used)]

// Once, for every file (`use crate::common;`). A copy per file (`mod common;`)
// took the compiler over 5 GB.
mod common;

#[path = "accounts.rs"]
mod accounts;
#[path = "admin.rs"]
mod admin;
#[path = "app_update.rs"]
mod app_update;
#[path = "attachments.rs"]
mod attachments;
#[path = "backup.rs"]
mod backup;
#[path = "backup_log.rs"]
mod backup_log;
#[path = "backup_tamper.rs"]
mod backup_tamper;
#[path = "badges.rs"]
mod badges;
#[path = "bundles.rs"]
mod bundles;
#[path = "call_host.rs"]
mod call_host;
#[path = "call_log.rs"]
mod call_log;
#[path = "calls.rs"]
mod calls;
#[path = "channel.rs"]
mod channel;
#[path = "channel_cli.rs"]
mod channel_cli;
#[path = "channel_cost.rs"]
mod channel_cost;
#[path = "channel_logs.rs"]
mod channel_logs;
#[path = "channel_reader.rs"]
mod channel_reader;
#[path = "conn_limits.rs"]
mod conn_limits;
#[path = "contacts.rs"]
mod contacts;
#[path = "core_d35.rs"]
mod core_d35;
#[path = "database.rs"]
mod database;
#[path = "delivery.rs"]
mod delivery;
#[path = "deploy_tls.rs"]
mod deploy_tls;
#[path = "deposit_race.rs"]
mod deposit_race;
#[path = "disappearing.rs"]
mod disappearing;
#[path = "e2e.rs"]
mod e2e;
#[path = "edits_reactions.rs"]
mod edits_reactions;
#[path = "epoch_author.rs"]
mod epoch_author;
#[path = "feed.rs"]
mod feed;
#[path = "feed_queries.rs"]
mod feed_queries;
#[path = "files.rs"]
mod files;
#[path = "fixed_requests.rs"]
mod fixed_requests;
#[path = "forward.rs"]
mod forward;
#[path = "group_calls.rs"]
mod group_calls;
#[path = "group_changes.rs"]
mod group_changes;
#[path = "group_files.rs"]
mod group_files;
#[path = "group_info.rs"]
mod group_info;
#[path = "group_invites.rs"]
mod group_invites;
#[path = "group_link_uses.rs"]
mod group_link_uses;
#[path = "group_moderation.rs"]
mod group_moderation;
#[path = "group_notifications.rs"]
mod group_notifications;
#[path = "group_policy.rs"]
mod group_policy;
#[path = "group_rest.rs"]
mod group_rest;
#[path = "group_trust.rs"]
mod group_trust;
#[path = "groups.rs"]
mod groups;
#[path = "hostile.rs"]
mod hostile;
#[path = "hostile_server.rs"]
mod hostile_server;
#[path = "household_backup.rs"]
mod household_backup;
#[path = "household_devices.rs"]
mod household_devices;
#[path = "household_enrol.rs"]
mod household_enrol;
#[path = "household_hostile.rs"]
mod household_hostile;
#[path = "household_lifecycle.rs"]
mod household_lifecycle;
#[path = "household_pairing.rs"]
mod household_pairing;
#[path = "idle_budget.rs"]
mod idle_budget;
#[path = "issuer.rs"]
mod issuer;
#[path = "ker_postgres.rs"]
mod ker_postgres;
#[path = "key_bytes.rs"]
mod key_bytes;
#[path = "key_check.rs"]
mod key_check;
#[path = "key_confirmation.rs"]
mod key_confirmation;
#[path = "key_hold.rs"]
mod key_hold;
#[path = "key_late.rs"]
mod key_late;
#[path = "key_revocation.rs"]
mod key_revocation;
#[path = "key_transparency.rs"]
mod key_transparency;
#[path = "lost_commit.rs"]
mod lost_commit;
#[path = "media.rs"]
mod media;
#[path = "message_basics.rs"]
mod message_basics;
#[path = "message_ids.rs"]
mod message_ids;
#[path = "migrations_policy.rs"]
mod migrations_policy;
#[path = "no_group_on_server.rs"]
mod no_group_on_server;
#[path = "no_watch_stored.rs"]
mod no_watch_stored;
#[path = "notifications.rs"]
mod notifications;
#[path = "p2_fixtures.rs"]
mod p2_fixtures;
#[path = "p3_exit.rs"]
mod p3_exit;
#[path = "p4_exit.rs"]
mod p4_exit;
#[path = "pins.rs"]
mod pins;
#[path = "poste_dos.rs"]
mod poste_dos;
#[path = "profiles.rs"]
mod profiles;
#[path = "read_receipts.rs"]
mod read_receipts;
#[path = "replies.rs"]
mod replies;
#[path = "reports.rs"]
mod reports;
#[path = "resilience.rs"]
mod resilience;
#[path = "saved.rs"]
mod saved;
#[path = "session_renew.rs"]
mod session_renew;
#[path = "silent_send.rs"]
mod silent_send;
#[path = "slow_subscriber.rs"]
mod slow_subscriber;
#[path = "stolen_state.rs"]
mod stolen_state;
#[path = "transparency.rs"]
mod transparency;
#[path = "typing.rs"]
mod typing;
#[path = "wake.rs"]
mod wake;
#[path = "web_cli.rs"]
mod web_cli;
#[path = "witnesses.rs"]
mod witnesses;

#[test]
fn every_test_file_is_in_the_list() {
    let list = include_str!("all.rs");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut wrong = Vec::new();
    for path in std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()) {
        let Some(name) = path.file_name().and_then(|n| n.to_str()?.strip_suffix(".rs")) else { continue };
        if name == "all" {
            continue;
        }
        if !list.contains(&format!("\n#[path = \"{name}.rs\"]\nmod {name};\n")) {
            wrong.push(format!("{name}.rs does not run: add it to tests/all.rs"));
        }
        if std::fs::read_to_string(&path).unwrap().lines().any(|line| line == "mod common;") {
            wrong.push(format!("{name}.rs: write `use crate::common;`, not `mod common;`"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

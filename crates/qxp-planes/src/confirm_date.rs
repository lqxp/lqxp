//! `qxp confirm-date`: after a jump of the server's date by more
//! than 30 days the purges wait for the operator, who sees first what they
//! will delete.

use sqlx::PgPool;

use crate::channel_admin::date_of_day;
use crate::db::{connect, Schema};
use crate::guichet::{oldest_kept_week, week_of_day, Guichet, STORE_PURGE_CLOCK};
use crate::{now_ms, PlaneError, PlaneResult, PlanesConfig};

/// Shows the date and what the purges delete at that date; follows it when
/// `date` is the server's.
pub async fn run(config: &PlanesConfig, date: Option<&str>) -> PlaneResult<String> {
    let guichet = connect(&config.guichet_db, Schema::Guichet, 1).await?;
    let clock = Guichet::load_purge_clock(&guichet).await?;
    let now = now_ms();
    let by = clock.day(now);
    let today = qxp_core::client::day_of(now);
    let shown = date_of_day(today);
    if date.is_some_and(|d| d != shown) {
        return Err(PlaneError::Web(format!("the date of this server is {shown}: set it right first, or give that date")));
    }
    if by == today {
        return Ok(format!("Date of this server: {shown}. The purges follow it: nothing to confirm."));
    }
    let poste = connect(&config.poste_db, Schema::Poste, 1).await?;
    let back = |days: u32| i64::from(today) - i64::from(days);
    let hour = i64::try_from(now / 3_600_000).unwrap_or(0);
    let week = i64::from(oldest_kept_week(week_of_day(today), config.inactive_account_days));
    let mut said = format!("Date of this server: {shown}. The purges go by {}.\nOnce they follow the date they delete for good:\n", date_of_day(by));
    for (what, pool, sql, bound) in [
        ("accounts not used for too long", &guichet, "SELECT count(*) FROM accounts WHERE last_login_week < $1", week),
        ("sessions expired", &guichet, "SELECT count(*) FROM sessions WHERE expires_hour < $1", hour),
        ("invitations expired", &guichet, "SELECT count(*) FROM invites WHERE expires_day < $1", i64::from(today)),
        ("backups not updated for too long", &poste, "SELECT count(*) FROM backups WHERE updated_day < $1", back(config.inactive_account_days)),
        ("messages past their retention", &poste, "SELECT count(*) FROM feed_items WHERE created_day < $1 AND epoch < (SELECT max(epoch) FROM feed_epochs)", back(config.retention_days)),
        ("files and other objects expired", &poste, "SELECT count(*) FROM objects WHERE expires_hour <= $1", hour),
        ("reports past their retention", &poste, "SELECT (SELECT count(*) FROM reports WHERE hour < $1 * 24) + (SELECT count(*) FROM sealed_reports WHERE day < $1)", back(config.report_retention_days)),
    ] {
        said.push_str(&format!("  {} {what}\n", count(pool, sql, bound).await?));
    }
    said.push_str("and the technical records of the same age.\n");
    if date.is_none() {
        said.push_str(&format!("Nothing is changed. If {shown} is the true date, run this command again with `--date {shown}`."));
        return Ok(said);
    }
    clock.confirm(today);
    sqlx::query(STORE_PURGE_CLOCK).bind(clock.encode()).execute(&guichet).await?;
    said.push_str("Confirmed. A running server follows the date within the hour, a stopped one when it starts.");
    Ok(said)
}

async fn count(pool: &PgPool, sql: &'static str, bound: i64) -> PlaneResult<i64> {
    Ok(sqlx::query_scalar(sql).bind(bound).fetch_one(pool).await?)
}

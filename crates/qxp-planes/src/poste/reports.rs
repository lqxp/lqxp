//! Reports to the server's admins ([`qxp_core::report`]): the list of the
//! admin devices that read them, and the sealed copies each one fetches
//! through the admin plane. The Poste learns that a report came, on which
//! day and for how many readers; never from whom, nor about what.

use qxp_core::kdf::sha256;
use qxp_core::report::{list_hash, usable_key, ReportPage, SealedReport, PAGE};
use qxp_core::tokens::Context;
use qxp_wire::body::{ErrorCode, Report, ReportAck, ReportKeys, REPORT_KEYS_MAX_LEN, REPORT_MAX_READERS};
use qxp_wire::op;
use sqlx::Row;

use super::rpc::{err, Answer};
use super::Poste;
use crate::{i64_of, u64_of, PlaneError, PlaneResult};

/// Reports kept at most, for all the admins together. Their own cap, out
/// of the store budget: files that fill the store refuse no report. With
/// ten readers, 523 MB.
pub const MAX_REPORTS: i64 = 10_000;
/// Reports accepted from everyone together: one a second, bursts of 60.
pub(super) const RATE: (u32, u32) = (1, 60);

/// What an admin's app asks for to show a badge: enough to know that
/// something waits, without the reports themselves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Waiting {
    /// Id of the newest report this device has not marked, 0 for none.
    pub newest: u64,
    pub count: u32,
    /// Day the oldest one arrived.
    pub since_day: u32,
}

/// `REPORT_KEYS`: the same answer for everyone, and free: a device asks
/// before it draws on a token.
pub(super) async fn keys(poste: &Poste, body: &[u8]) -> Answer {
    if !body.is_empty() {
        return Err(err(ErrorCode::Invalid));
    }
    let readers = sqlx::query_scalar::<_, Vec<u8>>("SELECT key FROM report_readers ORDER BY place LIMIT $1")
        .bind(i64::try_from(REPORT_MAX_READERS).unwrap_or(0))
        .fetch_all(&poste.pool)
        .await
        .map_err(|_| err(ErrorCode::Unavailable))?;
    let mut out = [0u8; REPORT_KEYS_MAX_LEN];
    let len = ReportKeys { keys: &readers.concat() }.encode(&mut out).map_err(|_| err(ErrorCode::Unavailable))?;
    Ok((op::REPORT_KEYS, out[..len].to_vec()))
}

/// `REPORT`. The token and the report are one transaction, and in every
/// answer but `Kept` the token is not spent.
pub(super) async fn submit(poste: &Poste, body: &[u8]) -> Answer {
    let ack = |a: ReportAck| Ok((op::REPORT_ACK, a.encode().to_vec()));
    let db = |_: sqlx::Error| err(ErrorCode::Unavailable);
    let r = Report::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    let (nonce, day) = poste.tokens.verify(Context::Report, r.token).await.map_err(err)?;
    let digest = sha256(&[b"qxp/report-body/v1", body]);
    // The answer was lost: the same request again.
    let known = || sqlx::query_scalar::<_, i32>("SELECT 1 FROM sealed_reports WHERE digest = $1").bind(&digest[..]);
    if known().fetch_optional(&poste.pool).await.map_err(db)?.is_some() {
        return ack(ReportAck::Kept);
    }
    let mut tx = poste.pool.begin().await.map_err(db)?;
    // Locked against the removal of a reader, whose copy would be left.
    let readers = sqlx::query("SELECT admin, key FROM report_readers ORDER BY place LIMIT $1 FOR SHARE")
        .bind(i64::try_from(REPORT_MAX_READERS).unwrap_or(0))
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
    if readers.is_empty() {
        return ack(ReportAck::Nobody);
    }
    let mut list: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(readers.len());
    for row in &readers {
        list.push((row.try_get("admin").map_err(db)?, row.try_get("key").map_err(db)?));
    }
    if r.list_hash != list_hash(list.iter().map(|(_, key)| &key[..])) || r.iter().len() != list.len() {
        return ack(ReportAck::ListChanged);
    }
    let spent = sqlx::query("INSERT INTO spent_tokens (nonce, day) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(&nonce[..])
        .bind(i32::try_from(day).map_err(|_| err(ErrorCode::Invalid))?)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    if spent.rows_affected() != 1 {
        drop(tx);
        // Spent by the same request, sent twice at once?
        return match known().fetch_optional(&poste.pool).await.map_err(db)? {
            Some(_) => ack(ReportAck::Kept),
            None => Err(err(ErrorCode::DoubleSpend)),
        };
    }
    // Shared by everyone, so charged once the token is known to be unspent:
    // one spent token must not use it up. A refusal gives the token back.
    poste.reports.take().map_err(|wait| (ErrorCode::Quota, wait))?;
    // Count and insert under one lock: two reports cannot pass the cap.
    sqlx::query("LOCK TABLE sealed_reports IN SHARE ROW EXCLUSIVE MODE").execute(&mut *tx).await.map_err(db)?;
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM sealed_reports").fetch_one(&mut *tx).await.map_err(db)?;
    if held >= MAX_REPORTS {
        return ack(ReportAck::Full);
    }
    let id: i64 = sqlx::query_scalar("INSERT INTO sealed_reports (day, digest, list) VALUES ($1, $2, $3) RETURNING id")
        .bind(i32::try_from(crate::today()).map_err(|_| err(ErrorCode::Unavailable))?)
        .bind(&digest[..])
        .bind(&r.list_hash[..])
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    for ((admin, _), part) in list.iter().zip(r.iter()) {
        sqlx::query("INSERT INTO report_parts (report, admin, part) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(admin)
            .bind(part)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    }
    tx.commit().await.map_err(db)?;
    ack(ReportAck::Kept)
}

/// For the admin plane. `admin`: hash of the asking device's admin key; it
/// reaches its own copies only.
impl Poste {
    /// Makes `admin` a reader with `key`, and says whether that is new;
    /// `None` when nothing can be sealed for that key.
    pub async fn set_report_reader(&self, admin: &[u8; 32], key: &[u8]) -> PlaneResult<Option<bool>> {
        if !usable_key(key) {
            return Ok(None);
        }
        let set = sqlx::query(
            "INSERT INTO report_readers (admin, key) VALUES ($1, $2)
             ON CONFLICT (admin) DO UPDATE SET key = excluded.key WHERE report_readers.key <> excluded.key",
        )
        .bind(&admin[..])
        .bind(key)
        .execute(&self.pool)
        .await?;
        Ok(Some(set.rows_affected() == 1))
    }

    /// Removes every reader that is not in `admins`, with its copies.
    pub async fn keep_report_readers(&self, admins: &[[u8; 32]]) -> PlaneResult<u64> {
        let admins: Vec<&[u8]> = admins.iter().map(|a| &a[..]).collect();
        let gone = sqlx::query("DELETE FROM report_readers WHERE NOT admin = ANY($1)").bind(&admins).execute(&self.pool).await?.rows_affected();
        if gone > 0 {
            self.drop_unread_reports().await?;
        }
        Ok(gone)
    }

    /// Reports of which no copy is left.
    async fn drop_unread_reports(&self) -> PlaneResult<()> {
        sqlx::query("DELETE FROM sealed_reports r WHERE NOT EXISTS (SELECT 1 FROM report_parts p WHERE p.report = r.id)")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Up to [`PAGE`] copies of `admin`, newest first, older than `before`.
    pub async fn report_page(&self, admin: &[u8; 32], before: Option<u64>, keep_days: u32) -> PlaneResult<ReportPage> {
        let rows = sqlx::query(
            "SELECT r.id, r.day, r.list, p.part, p.done FROM report_parts p JOIN sealed_reports r ON r.id = p.report
             WHERE p.admin = $1 AND ($2::bigint IS NULL OR r.id < $2) ORDER BY r.id DESC LIMIT $3",
        )
        .bind(&admin[..])
        .bind(before.map(i64_of).transpose()?)
        .bind(i64::try_from(PAGE).unwrap_or(0))
        .fetch_all(&self.pool)
        .await?;
        let mut reports = Vec::with_capacity(rows.len());
        for row in rows {
            let day = u32_of(row.try_get("day")?)?;
            reports.push(SealedReport {
                id: u64_of(row.try_get("id")?)?,
                day,
                last_day: day.saturating_add(keep_days),
                done: row.try_get("done")?,
                list: row.try_get::<Vec<u8>, _>("list")?.try_into().map_err(|_| PlaneError::State("report list"))?,
                part: row.try_get("part")?,
            });
        }
        Ok(ReportPage { waiting: self.reports_waiting(admin).await?.count, reports })
    }

    /// What waits for `admin`.
    pub async fn reports_waiting(&self, admin: &[u8; 32]) -> PlaneResult<Waiting> {
        let row = sqlx::query(
            "SELECT count(*) AS n, coalesce(max(r.id), 0) AS newest, coalesce(min(r.day), 0) AS since
             FROM report_parts p JOIN sealed_reports r ON r.id = p.report WHERE p.admin = $1 AND NOT p.done",
        )
        .bind(&admin[..])
        .fetch_one(&self.pool)
        .await?;
        Ok(Waiting {
            newest: u64_of(row.try_get("newest")?)?,
            count: u32::try_from(row.try_get::<i64, _>("n")?).unwrap_or(u32::MAX),
            since_day: u32_of(row.try_get("since")?)?,
        })
    }

    /// Marks `admin`'s own copy; false when it has none of that report.
    pub async fn mark_report(&self, admin: &[u8; 32], id: u64, done: bool) -> PlaneResult<bool> {
        let changed = sqlx::query("UPDATE report_parts SET done = $3 WHERE admin = $1 AND report = $2")
            .bind(&admin[..])
            .bind(i64_of(id)?)
            .bind(done)
            .execute(&self.pool)
            .await?;
        Ok(changed.rows_affected() == 1)
    }

    /// Erases `admin`'s own copy, and the report once nobody has one.
    pub async fn erase_report(&self, admin: &[u8; 32], id: u64) -> PlaneResult<bool> {
        let erased = sqlx::query("DELETE FROM report_parts WHERE admin = $1 AND report = $2")
            .bind(&admin[..])
            .bind(i64_of(id)?)
            .execute(&self.pool)
            .await?;
        if erased.rows_affected() == 0 {
            return Ok(false);
        }
        self.drop_unread_reports().await?;
        Ok(true)
    }
}

/// Erases reports that arrived more than `keep_days` before `today`, and
/// the clear ones of an older server, with or without admins.
pub(super) async fn purge(pool: &sqlx::PgPool, today: i64, keep_days: u32) -> PlaneResult<()> {
    let first = today - i64::from(keep_days);
    sqlx::query("DELETE FROM sealed_reports WHERE day < $1").bind(first).execute(pool).await?;
    sqlx::query("DELETE FROM reports WHERE hour < $1").bind(first * 24).execute(pool).await?;
    Ok(())
}

fn u32_of(v: i32) -> PlaneResult<u32> {
    u32::try_from(v).map_err(|_| PlaneError::State("negative value"))
}

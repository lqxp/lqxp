//! Global budget of the bytes the Poste stores for anyone holding tokens:
//! objects and backup chunks. Reports have a cap of their own. Tokens bound what one account pays for, not
//! what all of them together leave on the disk; past this budget a put is
//! refused (`Quota`) and counted, so the database volume never fills and
//! deposits, logins and checkpoints keep working. Objects stop at 90 % of
//! it: a store filled with files still takes recovery backups. The Poste
//! cannot tell a file from a group change, so both stop there.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use qxp_wire::body::ErrorCode;
use sqlx::postgres::PgPool;
use sqlx::Row;

use crate::now_ms;

/// A spent budget is measured again at most this often: deletions and
/// expiries are not tracked one by one.
const REMEASURE_MS: u64 = 60_000;

struct Usage {
    /// Bytes counted at the last measure plus those stored since: never
    /// below what is stored, so the budget errs on refusing.
    used: u64,
    measured_ms: u64,
}

pub struct StoreBudget {
    max_bytes: u64,
    usage: Mutex<Usage>,
    refused: AtomicU64,
}

/// Bytes of object and backup content stored now.
async fn measure(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let row = sqlx::query(
        "SELECT (SELECT coalesce(sum(octet_length(content)), 0) FROM objects)::bigint
              + (SELECT coalesce(sum(octet_length(content)), 0) FROM backup_parts)::bigint AS n",
    )
    .fetch_one(pool)
    .await?;
    Ok(u64::try_from(row.try_get::<i64, _>("n")?).unwrap_or(0))
}

impl StoreBudget {
    pub(crate) async fn start(pool: &PgPool, max_bytes: u64) -> Result<Self, sqlx::Error> {
        let used = measure(pool).await?;
        Ok(Self { max_bytes, usage: Mutex::new(Usage { used, measured_ms: now_ms() }), refused: AtomicU64::new(0) })
    }

    /// Puts refused because the budget was spent.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Takes `len` bytes for an object, from the first 90 % of the budget.
    pub(crate) async fn reserve_object(&self, pool: &PgPool, len: u64) -> Result<Reservation<'_>, ErrorCode> {
        self.reserve(pool, len, self.max_bytes - self.max_bytes / 10).await
    }

    /// Takes `len` bytes for a backup chunk, from the whole budget.
    pub(crate) async fn reserve_backup(&self, pool: &PgPool, len: u64) -> Result<Reservation<'_>, ErrorCode> {
        self.reserve(pool, len, self.max_bytes).await
    }

    /// Takes `len` bytes while at most `limit` are used, given back when the reservation
    /// is dropped without [`Reservation::keep`] (the put did not commit).
    async fn reserve(&self, pool: &PgPool, len: u64, limit: u64) -> Result<Reservation<'_>, ErrorCode> {
        if self.try_take(len, limit)? {
            return Ok(Reservation { budget: self, len });
        }
        let due = {
            let mut usage = self.usage.lock().map_err(|_| ErrorCode::Unavailable)?;
            let now = now_ms();
            let due = now.saturating_sub(usage.measured_ms) >= REMEASURE_MS;
            if due {
                usage.measured_ms = now;
            }
            due
        };
        if due {
            let stored = measure(pool).await.map_err(|_| ErrorCode::Unavailable)?;
            self.usage.lock().map_err(|_| ErrorCode::Unavailable)?.used = stored;
            if self.try_take(len, limit)? {
                return Ok(Reservation { budget: self, len });
            }
        }
        if self.refused.fetch_add(1, Ordering::Relaxed) == 0 {
            tracing::error!(max_bytes = self.max_bytes, limit, "object store budget spent: object puts are refused past 90 % of it, backup puts at its end");
        }
        Err(ErrorCode::Quota)
    }

    fn release(&self, len: u64) {
        if let Ok(mut usage) = self.usage.lock() {
            usage.used = usage.used.saturating_sub(len);
        }
    }

    fn try_take(&self, len: u64, limit: u64) -> Result<bool, ErrorCode> {
        let mut usage = self.usage.lock().map_err(|_| ErrorCode::Unavailable)?;
        match usage.used.checked_add(len).filter(|total| *total <= limit) {
            Some(total) => {
                usage.used = total;
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

/// Bytes taken from the budget for one put.
pub(crate) struct Reservation<'a> {
    budget: &'a StoreBudget,
    len: u64,
}

impl Reservation<'_> {
    /// The put committed: its bytes stay counted.
    pub(crate) fn keep(mut self) {
        self.len = 0;
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.budget.release(self.len);
    }
}

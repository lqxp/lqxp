//! Account-linked writes of the Guichet, held in memory and written
//! together, one transaction per window.
//!
//! PostgreSQL stamps every row with the id of the transaction that wrote
//! it, a counter shared by the whole cluster. A session written while its
//! owner logs in would carry an id next to that of the deposit or object
//! the owner writes a moment later in the Poste: whoever reads the
//! database would order the two and link the account to its anonymous
//! writes, past every rounded time. New sessions and last-login weeks
//! therefore wait here and reach the database in one transaction per
//! window (an hour by default), or earlier when the pending set is half
//! full; their transaction id then orders them only against the window,
//! among every login of that window. Login failures stay in memory: they
//! count within one hour only.
//!
//! What is written at once, and why:
//! * revocations (password change, login with the recovery words,
//!   account deletion, inactivity purge): a revoked session must not come
//!   back after a crash. They happen rarely, on an explicit act, and the
//!   first two also write the account's OPAQUE record.
//! * a new account and its OPAQUE records: the first login needs them.
//!
//! A crash (not a stop: the server writes the pending set on SIGTERM)
//! loses what waits, which is safe:
//! * sessions created since the last write: those devices are refused
//!   their session and log in again with the password. Nothing becomes
//!   valid that was not.
//! * last-login weeks: the stored week stays older. The inactivity purge
//!   writes the pending set first, so an account that logged in after the
//!   restart is never purged for it; one that did not and was at the limit
//!   is deleted at most one window early.
//! * login failures: each login gets its free attempts of the hour again
//!   once per restart, then a proof of work as before.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use sqlx::postgres::PgPool;
use tokio::sync::Notify;

/// Sessions waiting for the next write, at most: about 1.4 KiB each (an
/// ML-DSA-44 public key), so 46 MiB. Half of it starts a write.
pub const MAX_PENDING_SESSIONS: usize = 1 << 15;
/// Accounts whose login week waits for the next write, at most.
pub const MAX_PENDING_LOGINS: usize = 1 << 20;
/// Login failure counters of the hour, at most (about 20 MiB).
pub const MAX_FAILURE_COUNTERS: usize = 1 << 18;

#[derive(Clone)]
pub struct NewSession {
    pub account: i64,
    pub public_key: Vec<u8>,
    pub expires_hour: i64,
}

#[derive(Default)]
struct Pending {
    sessions: HashMap<[u8; 16], NewSession>,
    /// Week of the last login per account.
    logins: HashMap<i64, i32>,
}

#[derive(Default)]
pub struct AccountWrites {
    pending: Mutex<Pending>,
    /// Held while the pending set is written, and by the writes done at
    /// once (revocations, deletions), so that a batch never inserts a
    /// session that a concurrent revocation already deleted.
    writing: tokio::sync::Mutex<()>,
    /// Woken when the pending set is half full.
    pub(crate) full: Notify,
    /// Sessions and login weeks refused because the pending set was full.
    refused: AtomicU64,
}

impl AccountWrites {
    fn pending(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps a new session for the next write; false when the pending set
    /// is full (the client retries after the write).
    pub fn add_session(&self, id: [u8; 16], session: NewSession) -> bool {
        let mut pending = self.pending();
        if pending.sessions.len() >= MAX_PENDING_SESSIONS {
            self.refused.fetch_add(1, Ordering::Relaxed);
            self.full.notify_one();
            return false;
        }
        pending.sessions.insert(id, session);
        if pending.sessions.len() >= MAX_PENDING_SESSIONS / 2 {
            self.full.notify_one();
        }
        true
    }

    /// A session not written yet.
    pub fn session(&self, id: &[u8]) -> Option<NewSession> {
        let id: [u8; 16] = id.try_into().ok()?;
        self.pending().sessions.get(&id).cloned()
    }

    /// Records a login of `account` in `week`.
    pub fn touch(&self, account: i64, week: i32) {
        let mut pending = self.pending();
        if pending.logins.len() >= MAX_PENDING_LOGINS && !pending.logins.contains_key(&account) {
            self.refused.fetch_add(1, Ordering::Relaxed);
            self.full.notify_one();
            return;
        }
        let stored = pending.logins.entry(account).or_insert(week);
        *stored = (*stored).max(week);
        if pending.logins.len() >= MAX_PENDING_LOGINS / 2 {
            self.full.notify_one();
        }
    }

    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Excludes batch writes while the caller writes at once.
    pub async fn hold(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.writing.lock().await
    }

    /// Drops the pending sessions of `account` but `keep`. Called under
    /// [`Self::hold`], with the deletion of its written ones.
    pub fn revoke(&self, account: i64, keep: Option<[u8; 16]>) {
        self.pending().sessions.retain(|id, s| s.account != account || Some(*id) == keep);
    }

    /// Drops everything pending of a deleted account.
    pub fn forget(&self, account: i64) {
        self.revoke(account, None);
        self.pending().logins.remove(&account);
    }

    /// Writes the pending set in one transaction.
    pub async fn flush(&self, pool: &PgPool) -> Result<(), sqlx::Error> {
        let _writing = self.hold().await;
        self.flush_held(pool).await
    }

    /// [`Self::flush`] for a caller holding [`Self::hold`]. What arrives
    /// meanwhile stays pending; what was written leaves memory only once
    /// committed, so lookups find a session in memory or in the database
    /// at every moment.
    pub async fn flush_held(&self, pool: &PgPool) -> Result<(), sqlx::Error> {
        let (ids, accounts, keys, expiries, login_accounts, weeks) = {
            let pending = self.pending();
            if pending.sessions.is_empty() && pending.logins.is_empty() {
                return Ok(());
            }
            let mut ids = Vec::with_capacity(pending.sessions.len());
            let mut accounts = Vec::with_capacity(pending.sessions.len());
            let mut keys = Vec::with_capacity(pending.sessions.len());
            let mut expiries = Vec::with_capacity(pending.sessions.len());
            for (id, s) in &pending.sessions {
                ids.push(id.to_vec());
                accounts.push(s.account);
                keys.push(s.public_key.clone());
                expiries.push(s.expires_hour);
            }
            let (login_accounts, weeks): (Vec<i64>, Vec<i32>) = pending.logins.iter().map(|(a, w)| (*a, *w)).unzip();
            (ids, accounts, keys, expiries, login_accounts, weeks)
        };
        let mut tx = pool.begin().await?;
        sqlx::query(
            "UPDATE accounts SET last_login_week = t.week FROM unnest($1::BIGINT[], $2::INT[]) AS t(id, week)
             WHERE accounts.id = t.id AND accounts.last_login_week < t.week",
        )
        .bind(&login_accounts)
        .bind(&weeks)
        .execute(&mut *tx)
        .await?;
        // An account deleted since its login has no row to point to.
        sqlx::query(
            "INSERT INTO sessions (id, account_id, public_key, expires_hour)
             SELECT t.id, t.account_id, t.public_key, t.expires_hour
             FROM unnest($1::BYTEA[], $2::BIGINT[], $3::BYTEA[], $4::BIGINT[]) AS t(id, account_id, public_key, expires_hour)
             WHERE EXISTS (SELECT 1 FROM accounts a WHERE a.id = t.account_id)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&ids)
        .bind(&accounts)
        .bind(&keys)
        .bind(&expiries)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut pending = self.pending();
        for id in &ids {
            if let Ok(id) = <[u8; 16]>::try_from(id.as_slice()) {
                pending.sessions.remove(&id);
            }
        }
        for (account, week) in login_accounts.iter().zip(&weeks) {
            if pending.logins.get(account) == Some(week) {
                pending.logins.remove(account);
            }
        }
        Ok(())
    }
}

/// Failed logins per keyed login in the current hour, in memory only.
#[derive(Default)]
pub struct Failures {
    counters: Mutex<HashMap<[u8; 32], (i64, i32)>>,
    untracked: AtomicU64,
}

impl Failures {
    fn counters(&self) -> MutexGuard<'_, HashMap<[u8; 32], (i64, i32)>> {
        self.counters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Failures of `key` in `hour`. While the map is full of this hour's
    /// counters, an untracked login counts as having used its free
    /// attempts: work is asked rather than allowing unlimited guesses.
    pub fn get(&self, key: &[u8; 32], hour: i64, free: i32) -> i32 {
        let counters = self.counters();
        match counters.get(key) {
            Some(&(h, n)) if h == hour => n,
            None if counters.len() >= MAX_FAILURE_COUNTERS => free,
            _ => 0,
        }
    }

    pub fn record(&self, key: [u8; 32], hour: i64) {
        let mut counters = self.counters();
        if counters.len() >= MAX_FAILURE_COUNTERS && !counters.contains_key(&key) {
            counters.retain(|_, (h, _)| *h == hour);
            if counters.len() >= MAX_FAILURE_COUNTERS {
                self.untracked.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        let entry = counters.entry(key).or_insert((hour, 0));
        if entry.0 != hour {
            *entry = (hour, 0);
        }
        entry.1 = entry.1.saturating_add(1);
    }

    pub fn forgive(&self, key: &[u8; 32], hour: i64) {
        if let Some((h, n)) = self.counters().get_mut(key) {
            if *h == hour && *n > 0 {
                *n -= 1;
            }
        }
    }

    /// Drops the counters of past hours.
    pub fn purge(&self, hour: i64) {
        self.counters().retain(|_, (h, _)| *h == hour);
    }

    pub fn untracked(&self) -> u64 {
        self.untracked.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_count_per_hour_and_a_full_map_asks_for_work() {
        let f = Failures::default();
        f.record([1; 32], 10);
        f.record([1; 32], 10);
        f.forgive(&[1; 32], 10);
        assert_eq!(f.get(&[1; 32], 10, 5), 1);
        assert_eq!(f.get(&[1; 32], 11, 5), 0, "a new hour starts from zero");
        f.record([1; 32], 11);
        assert_eq!(f.get(&[1; 32], 11, 5), 1);
        let mut counters = f.counters();
        for i in 0..MAX_FAILURE_COUNTERS as u32 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&i.to_le_bytes());
            key[4] = 2;
            counters.insert(key, (11, 1));
        }
        drop(counters);
        assert_eq!(f.get(&[3; 32], 11, 5), 5, "untracked while full");
        f.record([3; 32], 11);
        assert_eq!(f.untracked(), 1);
        // Last hour's counters make room.
        f.purge(12);
        f.record([3; 32], 12);
        assert_eq!(f.get(&[3; 32], 12, 5), 1);
    }

    #[test]
    fn revocations_drop_pending_sessions_but_the_kept_one() {
        let w = AccountWrites::default();
        let session = |account| NewSession { account, public_key: Vec::new(), expires_hour: 1 };
        assert!(w.add_session([1; 16], session(7)));
        assert!(w.add_session([2; 16], session(7)));
        assert!(w.add_session([3; 16], session(8)));
        w.touch(7, 100);
        w.touch(7, 99);
        assert_eq!(w.pending().logins[&7], 100, "the latest week stays");
        w.revoke(7, Some([2; 16]));
        assert!(w.session(&[1; 16]).is_none());
        assert!(w.session(&[2; 16]).is_some());
        w.forget(8);
        assert!(w.session(&[3; 16]).is_none());
        // [2; 16] is still pending.
        for i in 0..MAX_PENDING_SESSIONS as u32 - 1 {
            let mut id = [9; 16];
            id[..4].copy_from_slice(&i.to_le_bytes());
            assert!(w.add_session(id, session(9)));
        }
        assert!(!w.add_session([4; 16], session(9)), "bounded");
        assert_eq!(w.refused(), 1);
    }
}

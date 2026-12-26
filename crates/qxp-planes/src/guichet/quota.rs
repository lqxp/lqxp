//! Per-account token counters of the Guichet, in memory only: how many
//! tokens an account withdraws tells how much it sends, so the counts
//! never reach the database or the logs.
//!
//! Both maps are bounded. A full map first drops past days or minutes; a
//! counter that still does not fit is not kept. Without a daily counter
//! an account gets no free tokens (proof of work instead) until there is
//! room again; without a minute counter it escapes the burst guard, and
//! the global deposit rate of the Poste still holds.
//!
//! A restart forgets every count. Each restart lets an account draw its
//! free quota once more per context, for the day of the restart and for
//! the next day (issuer keys exist for both), and opens a fresh minute of
//! the burst guard. Free tokens per account and context within a day are
//! thus at most `free_tokens_per_day` x (restarts that day + 1), and the
//! burst guard alone caps a tracked account at `tokens_per_minute` x 1 440
//! a day per context however often the process restarts.

use std::collections::HashMap;

/// Bound of each map. At the bound a map has 2^21 buckets: about 50 MiB
/// for the daily counters and 70 MiB for the minute counters.
pub const MAX_COUNTERS: usize = 1 << 20;

pub struct TokenCounters {
    free_per_day: u32,
    per_minute: u32,
    capacity: usize,
    /// Tokens issued per (account, context, day).
    daily: HashMap<(i64, u8, u32), u32>,
    /// Tokens issued per (account, context) in the minute stored with it.
    minute: HashMap<(i64, u8), (u64, u32)>,
    /// Counters not kept because a map was full.
    untracked: u64,
}

impl TokenCounters {
    #[must_use]
    pub fn new(free_per_day: u32, per_minute: u32, capacity: usize) -> Self {
        Self {
            free_per_day,
            per_minute,
            capacity,
            daily: HashMap::new(),
            minute: HashMap::new(),
            untracked: 0,
        }
    }

    /// Burst guard: checks, and with `charge` counts, `n` tokens of
    /// `context` for `account` in the minute of `now_ms`. `Err(ms)` is how
    /// long to wait before the next minute.
    pub fn burst(&mut self, account: i64, context: u8, n: u32, charge: bool, now_ms: u64) -> Result<(), u32> {
        let minute = now_ms / 60_000;
        let key = (account, context);
        let used = match self.minute.get(&key) {
            Some(&(m, used)) if m == minute => used,
            _ => 0,
        };
        if used.saturating_add(n) > self.per_minute {
            return Err(u32::try_from(60_000 - now_ms % 60_000).unwrap_or(60_000));
        }
        if !charge {
            return Ok(());
        }
        if self.minute.len() >= self.capacity && !self.minute.contains_key(&key) {
            self.minute.retain(|_, (m, _)| *m == minute);
        }
        if self.minute.len() < self.capacity || self.minute.contains_key(&key) {
            self.minute.insert(key, (minute, used + n));
        } else {
            self.untracked += 1;
        }
        Ok(())
    }

    /// Counts `n` tokens of `(account, context, day)`. With `free_only`,
    /// only when they fit in the free daily quota; returns whether they
    /// were counted. `today` lets a full map drop the counters of past
    /// days first.
    pub fn count(&mut self, account: i64, context: u8, day: u32, n: u32, free_only: bool, today: u32) -> bool {
        let key = (account, context, day);
        let total = self.issued(account, context, day).saturating_add(n);
        if free_only && total > self.free_per_day {
            return false;
        }
        if self.daily.len() >= self.capacity && !self.daily.contains_key(&key) {
            self.forget_days_before(today);
        }
        if self.daily.len() < self.capacity || self.daily.contains_key(&key) {
            self.daily.insert(key, total);
        } else if free_only {
            // Free tokens need a counter to bound them.
            return false;
        } else {
            self.untracked += 1;
        }
        true
    }

    #[must_use]
    pub fn issued(&self, account: i64, context: u8, day: u32) -> u32 {
        self.daily.get(&(account, context, day)).copied().unwrap_or(0)
    }

    /// Drops the daily counters of days before `today`: each day starts
    /// from zero.
    pub fn forget_days_before(&mut self, today: u32) {
        self.daily.retain(|(_, _, d), _| *d >= today);
    }

    #[must_use]
    pub fn untracked(&self) -> u64 {
        self.untracked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u32 = 20_000;
    const NOON: u64 = DAY as u64 * 86_400_000 + 43_200_000;

    /// at its configured defaults: 10 000 free tokens per
    /// account, context and day, then proof of work; 300 tokens a minute.
    #[test]
    fn the_free_quota_is_10_000_a_day_per_account_and_context() {
        let mut c = TokenCounters::new(10_000, 300, MAX_COUNTERS);
        for _ in 0..100 {
            assert!(c.count(1, 1, DAY, 100, true, DAY));
        }
        assert_eq!(c.issued(1, 1, DAY), 10_000);
        assert!(!c.count(1, 1, DAY, 1, true, DAY), "the 10 001st token is not free");
        assert_eq!(c.issued(1, 1, DAY), 10_000, "a refusal counts nothing");
        // After a proof of work it is counted, without a cap.
        assert!(c.count(1, 1, DAY, 1, false, DAY));
        assert_eq!(c.issued(1, 1, DAY), 10_001);
        // Other accounts, contexts and days have their own quota.
        assert!(c.count(2, 1, DAY, 10_000, true, DAY));
        assert!(c.count(1, 2, DAY, 10_000, true, DAY));
        assert!(c.count(1, 1, DAY + 1, 10_000, true, DAY));
        // The next day starts from zero.
        c.forget_days_before(DAY + 1);
        assert_eq!(c.issued(1, 1, DAY), 0);
        assert_eq!(c.issued(1, 1, DAY + 1), 10_000);
    }

    #[test]
    fn the_burst_guard_is_300_a_minute_per_account_and_context() {
        let mut c = TokenCounters::new(10_000, 300, MAX_COUNTERS);
        assert_eq!(c.burst(1, 1, 301, false, NOON), Err(60_000));
        assert!(c.burst(1, 1, 300, false, NOON).is_ok());
        assert!(c.burst(1, 1, 200, true, NOON).is_ok());
        assert!(c.burst(1, 1, 100, true, NOON + 1_000).is_ok());
        assert_eq!(c.burst(1, 1, 1, false, NOON + 1_000), Err(59_000));
        assert!(c.burst(2, 1, 300, true, NOON).is_ok(), "per account");
        assert!(c.burst(1, 2, 300, true, NOON).is_ok(), "per context");
        assert!(c.burst(1, 1, 300, true, NOON + 60_000).is_ok(), "the next minute starts from zero");
    }

    /// A full map stays bounded, past days and minutes go first. A daily
    /// counter that does not fit gets no free tokens, only paid ones
    /// (counted in `untracked`).
    #[test]
    fn a_full_counter_map_gives_no_free_tokens() {
        let mut c = TokenCounters::new(10, 5, 4);
        for account in 0..4 {
            assert!(c.count(account, 1, DAY - 1, 10, true, DAY - 1));
            assert!(c.burst(account, 1, 5, true, NOON - 60_000).is_ok());
        }
        // Yesterday's counters and last minute's make room.
        for account in 4..8 {
            assert!(c.count(account, 1, DAY, 10, true, DAY));
            assert!(c.burst(account, 1, 5, true, NOON).is_ok());
        }
        assert_eq!(c.daily.len(), 4);
        assert_eq!(c.minute.len(), 4);
        assert_eq!(c.untracked(), 0);
        // Full of today: a new account gets no free tokens, paid ones are
        // served but not counted.
        for _ in 0..3 {
            assert!(!c.count(8, 1, DAY, 10, true, DAY), "a new account while the map is full");
        }
        assert!(c.count(8, 1, DAY, 10, false, DAY));
        assert!(c.count(8, 1, DAY, 10, false, DAY));
        assert!(c.burst(8, 1, 5, true, NOON).is_ok());
        assert!(c.burst(8, 1, 5, true, NOON).is_ok());
        assert_eq!(c.daily.len(), 4);
        assert_eq!(c.minute.len(), 4);
        assert_eq!(c.untracked(), 4);
        // Accounts already counted stay limited.
        assert!(!c.count(4, 1, DAY, 1, true, DAY));
        assert!(c.burst(4, 1, 1, false, NOON).is_err());
    }
}

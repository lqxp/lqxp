//! The deposit token reserve: sized so that a burst of 200
//! deposits never waits for the Guichet, and refilled at times that do not
//! follow the deposits.
//!
//! The run below replays the refill rules of the client
//! (`ClientConfig::low_water`, `ClientConfig::refill_count`,
//! `maintenance::refill_window`, the flush delay after a refill that a
//! waiting deposit needed) on a simulated clock over four weeks of a heavy
//! user, and measures how well the issuance times predict the deposit
//! times. Deterministic: a fixed seed, no wall clock.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;

use qxp_core::client::maintenance::{refill_window, EMPTY_REFILL_MS};
use qxp_core::client::ClientConfig;
use qxp_core::tokens::Context;

const MINUTE: u64 = 60_000;
const DAY: u64 = 1_440 * MINUTE;

/// The configuration as shipped: only the fields without a default.
fn shipped() -> ClientConfig {
    serde_json::from_value(serde_json::json!({
        "guichetUrl": "", "posteRpcUrl": "", "posteFeedUrl": "", "vitrineUrl": "",
        "guichetStatic": "", "posteStatic": "", "checkpointKey": "", "logKey": "",
        "issuer": "", "origin": "", "feedId": 1, "inviteBase": ""
    }))
    .unwrap()
}

/// The settings before this change: no burst reserve (half a batch of 32),
/// refills 1 to 30 minutes after the reserve is crossed.
fn previous() -> ClientConfig {
    ClientConfig { deposit_burst: 0, refill_delay_ms: (60_000, 30 * MINUTE), ..shipped() }
}

/// SplitMix64: reproducible draws without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn range(&mut self, (lo, hi): (u64, u64)) -> u64 {
        if hi <= lo { lo } else { lo + self.next() % (hi - lo) }
    }

    fn exp(&mut self, mean: f64) -> u64 {
        (-(1.0 - self.unit()).ln() * mean) as u64
    }
}

/// Sends of a heavy user: awake 16 h a day, bursts at random times (about
/// 60 a day), mostly short, one in fifty between 100 and 200 messages,
/// typed 1 to 4 s apart. About 600 deposits a day.
fn user_sends(rng: &mut Rng, days: u64) -> Vec<u64> {
    let mut sends = Vec::new();
    let mut t = 0;
    loop {
        t += rng.exp(16.0 * 60.0 * MINUTE as f64 / 60.0);
        if t >= days * DAY {
            return sends;
        }
        if t % DAY >= 16 * 60 * MINUTE {
            continue;
        }
        let size = if rng.next().is_multiple_of(50) { rng.range((100, 201)) } else { 1 + rng.exp(6.0).min(60) };
        let mut at = t;
        for _ in 0..size {
            sends.push(at);
            at += rng.range((1_000, 4_000));
        }
        t = at;
    }
}

struct Run {
    /// Times the Poste sees deposits.
    deposits: Vec<u64>,
    /// Times the Guichet issues tokens.
    issuances: Vec<u64>,
    /// How long each deposit waited for a token (0: none).
    waits: Vec<u64>,
}

/// Replays the client's refill rules against `sends` with a maintenance
/// tick every second.
fn replay(config: &ClientConfig, sends: &[u64], rng: &mut Rng) -> Run {
    let low = config.low_water(Context::Deposit);
    // Full, as after a login.
    let mut held = config.refill_count(Context::Deposit, 0);
    let mut refill_at: Option<u64> = None;
    let mut flush_at = 0u64;
    let mut queued: VecDeque<u64> = VecDeque::new();
    let mut run = Run { deposits: Vec::new(), issuances: Vec::new(), waits: Vec::new() };
    let end = sends.last().copied().unwrap_or(0) + DAY;
    let mut next = 0;
    let mut t = 0;
    while t < end {
        while next < sends.len() && sends[next] <= t {
            if held > 0 && queued.is_empty() {
                held -= 1;
                run.deposits.push(t);
                run.waits.push(0);
            } else {
                queued.push_back(sends[next]);
                // An empty wallet brings the refill forward.
                let at = t + rng.range(refill_window(config, true));
                refill_at = Some(refill_at.map_or(at, |r| r.min(at)));
            }
            next += 1;
        }
        if refill_at.is_none() && held < low {
            refill_at = Some(t + rng.range(refill_window(config, held == 0)));
        }
        if refill_at.is_some_and(|r| r <= t) {
            held += config.refill_count(Context::Deposit, held);
            run.issuances.push(t);
            refill_at = None;
            if !queued.is_empty() {
                flush_at = flush_at.max(t + rng.range(config.flush_delay_ms));
            }
        }
        if t >= flush_at {
            while held > 0 {
                let Some(sent) = queued.pop_front() else { break };
                held -= 1;
                run.deposits.push(t);
                run.waits.push(t - sent);
            }
        }
        t += 1_000;
    }
    run
}

fn bins(times: &[u64], n: usize) -> Vec<f64> {
    let mut out = vec![0.0; n];
    for t in times {
        if let Some(b) = out.get_mut((*t / MINUTE) as usize) {
            *b += 1.0;
        }
    }
    out
}

fn pearson(x: &[f64], y: &[f64]) -> f64 {
    let n = x.len() as f64;
    let (mx, my) = (x.iter().sum::<f64>() / n, y.iter().sum::<f64>() / n);
    let (mut sxy, mut sxx, mut syy) = (0.0, 0.0, 0.0);
    for (a, b) in x.iter().zip(y) {
        sxy += (a - mx) * (b - my);
        sxx += (a - mx) * (a - mx);
        syy += (b - my) * (b - my);
    }
    sxy / (sxx * syy).sqrt()
}

/// Largest Pearson correlation between deposits per minute and issuances
/// per minute `lag` minutes later, over lags of 0 to 60 minutes (the
/// refill delay is at most 30 minutes, plus the flush delay).
fn max_lagged_correlation(run: &Run, minutes: usize) -> (f64, usize) {
    let deposits = bins(&run.deposits, minutes);
    let issuances = bins(&run.issuances, minutes);
    (0..=60)
        .map(|lag| (pearson(&deposits[..minutes - lag], &issuances[lag..]), lag))
        .fold((f64::MIN, 0), |best, c| if c.0 > best.0 { c } else { best })
}

#[test]
fn the_shipped_reserve_covers_a_200_message_burst_within_the_burst_guard() {
    let config = shipped();
    let low = config.low_water(Context::Deposit);
    assert!(low >= 200, "{low}");
    // The largest refill (from an empty wallet) fits the Guichet's burst
    // guard of 300 tokens a minute and context, and the cap of
    // tokens held per day.
    let largest = config.refill_count(Context::Deposit, 0);
    assert!(largest <= 300, "{largest}");
    assert!(largest <= qxp_core::client::account::MAX_TOKENS_PER_DAY);
    // A refill leaves at least one batch above the threshold.
    assert!(low - 1 + config.refill_count(Context::Deposit, low - 1) >= low + config.token_batch as usize);
    assert_eq!(config.refill_count(Context::Deposit, low + config.token_batch as usize), 0);
    // Other contexts keep half a batch.
    assert_eq!(config.low_water(Context::Subscribe), 16);
    // From the threshold, 200 deposits never find the wallet empty.
    let run = replay(&config, &[0; 200], &mut Rng(1));
    assert_eq!(run.waits.iter().filter(|w| **w > 0).count(), 0);
    assert!(EMPTY_REFILL_MS.0 >= 15_000);
}

/// Issuance times must not tell when the account deposits. Over 28 days
/// (40 320 one-minute bins), the deposits per minute and the issuances per
/// minute some lag later are compared by Pearson correlation, the best lag
/// of 0 to 60 minutes kept. The same measure against the issuances moved
/// by two weeks (no link left, same daily rhythm) gives the noise floor
/// of about 200 sparse events: 0.02 to 0.03 on this run. The bound is
/// 0.05, r^2 = 0.25 % of the issuance variance explained by the deposits
/// at the best lag; the settings it replaces score above 0.15 (asserted,
/// so the measure does see a leak).
#[test]
fn issuance_times_stay_decorrelated_from_deposit_times() {
    const DAYS: u64 = 28;
    let minutes = (DAYS * 1_440) as usize;
    let sends = user_sends(&mut Rng(7), DAYS);
    let now = replay(&shipped(), &sends, &mut Rng(11));
    let before = replay(&previous(), &sends, &mut Rng(11));
    let (r_now, lag_now) = max_lagged_correlation(&now, minutes);
    let (r_before, lag_before) = max_lagged_correlation(&before, minutes);
    let unlinked = Run {
        issuances: now.issuances.iter().map(|t| (t + 14 * DAY) % (DAYS * DAY)).collect(),
        deposits: now.deposits.clone(),
        waits: Vec::new(),
    };
    let (r_floor, _) = max_lagged_correlation(&unlinked, minutes);
    let waited = |run: &Run| run.waits.iter().filter(|w| **w > 0).count();
    eprintln!(
        "{} deposits; shipped: {} issuances, max r {r_now:.4} at {lag_now} min, {} waited; \
         previous: {} issuances, max r {r_before:.4} at {lag_before} min, {} waited; floor {r_floor:.4}",
        sends.len(),
        now.issuances.len(),
        waited(&now),
        before.issuances.len(),
        waited(&before)
    );
    assert_eq!(now.deposits.len(), sends.len());
    assert!(now.issuances.len() >= 100, "enough refills to measure: {}", now.issuances.len());
    assert!(r_now < 0.05, "issuances follow deposits: r = {r_now} at {lag_now} min");
    assert!(r_before > 0.15, "the measure misses the known leak: r = {r_before}");
    // No burst of this user (at most 200 messages) waited for a token.
    assert_eq!(waited(&now), 0);
}

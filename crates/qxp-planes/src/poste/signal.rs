//! `SIGNAL` on the request connection: a typing signal relayed at once to
//! the feed connections watching its label (through the watch index, so
//! other connections never wake), and kept nowhere. Nothing of
//! a signal reaches the database or a log; its token goes to the
//! spent-token registry like any other, so a restart does not let it pay
//! again.

use std::sync::atomic::{AtomicU64, Ordering};

use qxp_core::tokens::Context;
use qxp_wire::body::{ErrorCode, Signal, LABEL_LEN, SIGNALS_PER_TOKEN};
use qxp_wire::op;

use super::rpc::{err, Answer};
use super::Poste;
use crate::limits::Bucket;
use crate::ws::reply;

/// Signals relayed per second, all connections together: each one costs
/// an index lookup per prefix length in use and a queue push per watcher.
pub const SIGNALS_PER_SECOND: u32 = 400;
/// Signals one request connection may send per second, and in a burst. A
/// client sends at most one per 3 s while its user types.
pub const CONN_SIGNALS_PER_SECOND: u32 = 1;
pub const CONN_SIGNAL_BURST: u32 = 4;

/// Relay state of the Poste: counts only, nothing about who or which.
pub struct Signals {
    rate: Bucket,
    pub relayed: AtomicU64,
    /// Sent to a feed connection watching the label.
    pub delivered: AtomicU64,
    /// Missed by a watching feed connection whose queue was full.
    pub lagged: AtomicU64,
    /// Refused (rate, payment, replayed token).
    pub refused: AtomicU64,
}

impl Default for Signals {
    fn default() -> Self {
        Self {
            rate: Bucket::new(SIGNALS_PER_SECOND, SIGNALS_PER_SECOND),
            relayed: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            lagged: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }
    }
}

/// Signal limits of one request connection.
pub struct ConnSignals {
    rate: Bucket,
    /// Signals already paid by the last token spent here.
    prepaid: u32,
}

impl Default for ConnSignals {
    fn default() -> Self {
        Self {
            rate: Bucket::new(CONN_SIGNALS_PER_SECOND, CONN_SIGNAL_BURST),
            prepaid: 0,
        }
    }
}

pub(super) async fn relay(poste: &Poste, conn: &mut ConnSignals, body: &[u8]) -> Answer {
    let answer = relay_checked(poste, conn, body).await;
    if answer.is_err() {
        poste.signals.refused.fetch_add(1, Ordering::Relaxed);
    }
    answer
}

async fn relay_checked(poste: &Poste, conn: &mut ConnSignals, body: &[u8]) -> Answer {
    conn.rate.take().map_err(|wait| (ErrorCode::Quota, wait))?;
    let s = Signal::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    let signals = &poste.signals;
    if s.prepaid() {
        if conn.prepaid == 0 {
            return Err(err(ErrorCode::Unauthorized));
        }
        signals.rate.take().map_err(|wait| (ErrorCode::Quota, wait))?;
        conn.prepaid -= 1;
    } else {
        // The token first: a forged one must not take from the global rate.
        let (nonce, day) = poste.tokens.verify(Context::Signal, s.token).await.map_err(err)?;
        // The spend comes before the global rate, so replaying a spent
        // token never drains the rate shared by every connection.
        let day = i32::try_from(day).map_err(|_| err(ErrorCode::Invalid))?;
        let spent = sqlx::query("INSERT INTO spent_tokens (nonce, day) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(&nonce[..])
            .bind(day)
            .execute(&poste.pool)
            .await
            .map_err(|_| err(ErrorCode::Unavailable))?;
        if spent.rows_affected() != 1 {
            return Err(err(ErrorCode::DoubleSpend));
        }
        if let Err(wait) = signals.rate.take() {
            // Refused for the rate: the token stays usable.
            sqlx::query("DELETE FROM spent_tokens WHERE nonce = $1 AND day = $2")
                .bind(&nonce[..])
                .bind(day)
                .execute(&poste.pool)
                .await
                .map_err(|_| err(ErrorCode::Unavailable))?;
            return Err((ErrorCode::Quota, wait));
        }
        conn.prepaid = SIGNALS_PER_TOKEN - 1;
    }
    let relayed = s.relay().encode().map_err(|_| err(ErrorCode::Invalid))?;
    let msg = reply(op::SIGNAL, 0, &relayed).ok_or(err(ErrorCode::Unavailable))?;
    let label: [u8; LABEL_LEN] = s.label.try_into().map_err(|_| err(ErrorCode::Invalid))?;
    // A signal nobody watches is dropped: not an error.
    let (_, missed) = poste.hub.watch.route_signal(&label, &msg.into());
    signals.lagged.fetch_add(missed, Ordering::Relaxed);
    signals.relayed.fetch_add(1, Ordering::Relaxed);
    Ok((op::SIGNAL, relayed.to_vec()))
}

//! Request plane of the Poste, inside Noise hybridNK: `DEPOSIT`,
//! `OBJECT_PUT`/`OBJECT_GET`/`OBJECT_DELETE`, `BACKUP_SLOT_*`, `BACKUP_LOG`, `KT_PUT`,
//! `PROOF_REQ`, `CHECKPOINT_GET`, `SIGNAL`, `PING`, `CHANNEL_APPEND`, `LOG_APPEND`, `REPORT_KEYS`,
//! `REPORT`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use qxp_core::envelope::cap_hash;
use qxp_core::kdf::{ct_eq, sha256};
use qxp_core::tokens::Context;
use qxp_wire::body::{
    object_class_len, CheckpointGet, DepositAck, ErrorCode, Object, ObjectDelete, ObjectGet, ObjectPut, ObjectPutAck, Proof,
    ProofReq, Deposit, LATEST_EPOCH, OBJECT_DELETE_ACK_LEN, OBJECT_MAX_LEN, PROOF_MAX_LEN, SHORT_OBJECT_TTL_MINUTES,
};
use qxp_wire::{op, Direction, Flags, MessageBuilder, Plane};
use sqlx::Row;

use super::feed::DepositReq;
use super::Poste;
use crate::limits::{Bucket, ConnBudget, ConnLimits};
use crate::ws::{accept_noise, error_message, reply, Conn, NextRequest, NoiseConn};
use crate::now_ms;

/// Limits of a Poste request connection (the client rotates after 20
/// operations or 10 minutes).
pub const LIMITS: ConnLimits = ConnLimits {
    max_ops: 32,
    idle_ms: 60_000,
    lifetime_ms: 15 * 60_000,
    ops_per_second: 10,
};
/// Operations allowed in a burst on one connection.
pub const BURST: u32 = 20;
/// Longest object lifetime: welcome, commit and file objects live as long
/// as the feed keeps the item pointing at them (7 days). An object is erased
/// as soon as its last allowed read is served.
pub const MAX_TTL_HOURS: u16 = 168;
/// Reads of one object: a file chunk read by every member of its replica,
/// twice each, for a replica of up to 1 024 devices.
pub const MAX_READS: u16 = 2_048;
/// Whether an object may ask `max_reads` reads and live `ttl_hours` (0: a
/// short object, read once).
#[must_use]
pub fn object_limits_allowed(ttl_hours: u16, max_reads: u16) -> bool {
    if ttl_hours == 0 {
        return max_reads == 1;
    }
    ttl_hours <= MAX_TTL_HOURS && (1..=MAX_READS).contains(&max_reads)
}

/// Object operations since start: counts only, nothing about which object
/// or who asked.
#[derive(Debug, Default)]
pub struct ObjectCounters {
    pub stored: AtomicU64,
    pub served: AtomicU64,
    /// Objects erased because their last allowed read was served.
    pub erased_at_last_read: AtomicU64,
    pub deleted: AtomicU64,
}

/// Serves one request connection.
pub async fn serve(poste: Arc<Poste>, conn: Conn) {
    let welcome = poste.welcome();
    let Some(mut noise) = accept_noise(conn, Plane::Poste, &poste.noise, &welcome).await else {
        return;
    };
    let mut budget = ConnBudget::new(LIMITS);
    // Bursts up to the client's rotation threshold (20 operations).
    let bucket = Bucket::new(LIMITS.ops_per_second, BURST);
    let mut signals = super::signal::ConnSignals::default();
    // New deposits admitted on this connection: its lane in the global
    // rate. Lives and dies with the connection.
    let mut deposits = 0u32;
    loop {
        let deadline = budget.next_deadline(LIMITS.idle_ms, 0);
        let NextRequest::Records(requests) = noise.next(Plane::Poste, deadline).await else {
            break;
        };
        if !budget.charge(requests.len(), 0) {
            break;
        }
        for request in requests {
            let answer = if let Err(wait) = bucket.take() {
                error_message(request.rid, ErrorCode::Quota, wait)
            } else if request.op == op::CHECKPOINT_GET {
                match checkpoints(&poste, request.rid, &request.body).await {
                    Ok(messages) => {
                        for msg in messages {
                            if !noise.send(&msg).await {
                                return;
                            }
                        }
                        continue;
                    }
                    Err((code, retry)) => error_message(request.rid, code, retry),
                }
            } else {
                match handle(&poste, &mut signals, &mut deposits, request.op, &request.body).await {
                    Ok((code, body)) => reply(code, request.rid, &body)
                        .unwrap_or_else(|| error_message(request.rid, ErrorCode::Invalid, 0)),
                    Err((code, retry)) => error_message(request.rid, code, retry),
                }
            };
            if !noise.send(&answer).await {
                return;
            }
        }
    }
    close(noise).await;
}

async fn close(noise: NoiseConn) {
    noise.conn.close().await;
}

pub(super) type Answer = Result<(u8, Vec<u8>), (ErrorCode, u32)>;

pub(super) fn err(code: ErrorCode) -> (ErrorCode, u32) {
    (code, 0)
}

async fn handle(
    poste: &Poste,
    signals: &mut super::signal::ConnSignals,
    deposits: &mut u32,
    code: u8,
    body: &[u8],
) -> Answer {
    match code {
        op::SIGNAL => super::signal::relay(poste, signals, body).await,
        op::DEPOSIT => deposit(poste, deposits, body).await,
        op::OBJECT_PUT => object_put(poste, body).await,
        op::OBJECT_GET => object_get(poste, body).await,
        op::OBJECT_DELETE => object_delete(poste, body).await,
        op::BACKUP_SLOT_PUT => super::backup::put(poste, body).await,
        op::BACKUP_SLOT_GET => super::backup::get(poste, body).await,
        op::BACKUP_LOG => super::backup::log(poste, body).await,
        op::KT_PUT => super::backup::kt_put(poste, body).await,
        op::KT_LOOKUP => super::backup::kt_lookup(poste, body).await,
        op::KEY_REVOKE => super::backup::key_revoke(poste, body).await,
        op::PROOF_REQ => proof(poste, body).await,
        op::CHANNEL_APPEND => super::channel::append(poste, body).await,
        op::LOG_APPEND => super::channel::log_append(poste, body).await,
        op::REPORT_KEYS => super::reports::keys(poste, body).await,
        op::REPORT => super::reports::submit(poste, body).await,
        op::PING => Ok((op::PONG, body.to_vec())),
        _ => Err(err(ErrorCode::Unsupported)),
    }
}

/// digest of a deposit.
fn deposit_digest(d: &Deposit<'_>) -> [u8; 32] {
    sha256(&[b"qxp/deposit/v1", d.label, d.envelope, d.token, d.generation_id])
}

async fn deposit(poste: &Poste, lane: &mut u32, body: &[u8]) -> Answer {
    let d = Deposit::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    // The token is checked first: a forged token must not
    // consume the global rate shared by every user.
    let (nonce, token_day) = poste.tokens.verify(Context::Deposit, d.token).await.map_err(err)?;
    let digest = deposit_digest(&d);
    // A replay (the client lost the ACK) is answered from the database
    // before the hub lock, paid from its own bucket: replays are free of
    // the deposit rate but not unlimited.
    match poste.hub.committed(d.id, &digest).await {
        Ok(None) => {}
        known => {
            poste.replays.take().map_err(|wait| (ErrorCode::Quota, wait))?;
            let seq = known.map_err(err)?.ok_or(err(ErrorCode::Unavailable))?;
            let id = d.id.try_into().map_err(|_| err(ErrorCode::Invalid))?;
            return Ok((op::DEPOSIT_ACK, DepositAck { id, seq }.encode().to_vec()));
        }
    }
    // One global rate for the whole feed, charged inside the
    // deposit transaction once the id, token and generation id are known
    // to be new (replays and double spends cost nothing from it), after
    // the slot window and the label bucket's own rate. A connection that
    // has deposited little may draw on the floor of it.
    let seq = poste
        .hub
        .deposit(
            &DepositReq {
                id: d.id,
                label: d.label,
                envelope: d.envelope,
                generation_id: d.generation_id,
                digest,
                nonce,
                token_day,
            },
            || poste.admit_deposit(d.label, *lane),
        )
        .await?;
    *lane = lane.saturating_add(1);
    let id = d.id.try_into().map_err(|_| err(ErrorCode::Invalid))?;
    Ok((op::DEPOSIT_ACK, DepositAck { id, seq }.encode().to_vec()))
}

async fn object_put(poste: &Poste, body: &[u8]) -> Answer {
    let p = ObjectPut::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    if object_class_len(p.class).is_none() || !object_limits_allowed(p.ttl_hours, p.max_reads) {
        return Err(err(ErrorCode::Invalid));
    }
    let (nonce, day) = poste.tokens.verify(Context::ObjectPut, p.token).await.map_err(err)?;
    let reservation = poste.store.reserve_object(&poste.pool, p.content.len() as u64).await.map_err(err)?;
    // Rounded up to the hour, stored as an hour number; a
    // short object (ttl 0) lives 10 minutes, as a minute number.
    let (expires_ms, expires_minute) = if p.ttl_hours == 0 {
        let ms = (now_ms() + u64::from(SHORT_OBJECT_TTL_MINUTES) * 60_000).div_ceil(60_000) * 60_000;
        (ms, Some(i64::try_from(ms / 60_000).map_err(|_| err(ErrorCode::Invalid))?))
    } else {
        (crate::round_up_hour(now_ms() + u64::from(p.ttl_hours) * 3_600_000), None)
    };
    let expires_hour = expires_ms.div_ceil(3_600_000);
    let db = |_: sqlx::Error| err(ErrorCode::Unavailable);
    let mut tx = poste.pool.begin().await.map_err(db)?;
    let spent = sqlx::query("INSERT INTO spent_tokens (nonce, day) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(&nonce[..])
        .bind(i32::try_from(day).map_err(|_| err(ErrorCode::Invalid))?)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    if spent.rows_affected() != 1 {
        return Err(err(ErrorCode::DoubleSpend));
    }
    // Write once: an existing id is never replaced (rolled back, token
    // not spent).
    let inserted = sqlx::query(
        "INSERT INTO objects (id, class, content, read_cap_hash, delete_cap_hash, reads_left, expires_hour, expires_minute)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
    )
    .bind(p.id)
    .bind(i16::from(p.class))
    .bind(p.content)
    .bind(p.read_cap_hash)
    .bind(p.delete_cap_hash)
    .bind(i32::from(p.max_reads))
    .bind(i64::try_from(expires_hour).map_err(|_| err(ErrorCode::Invalid))?)
    .bind(expires_minute)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if inserted.rows_affected() != 1 {
        return Err(err(ErrorCode::Conflict));
    }
    tx.commit().await.map_err(db)?;
    reservation.keep();
    poste.objects.stored.fetch_add(1, Ordering::Relaxed);
    let id = p.id.try_into().map_err(|_| err(ErrorCode::Invalid))?;
    Ok((
        op::OBJECT_PUT_ACK,
        ObjectPutAck {
            id,
            expires_at_s: expires_ms / 1_000,
        }
        .encode()
        .to_vec(),
    ))
}

async fn object_get(poste: &Poste, body: &[u8]) -> Answer {
    let g = ObjectGet::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    let (nonce, day) = poste.tokens.verify(Context::ObjectGet, g.token).await.map_err(err)?;
    let db = |_: sqlx::Error| err(ErrorCode::Unavailable);
    let mut tx = poste.pool.begin().await.map_err(db)?;
    // The token is spent whatever the outcome: probing is never free.
    let spent = sqlx::query("INSERT INTO spent_tokens (nonce, day) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(&nonce[..])
        .bind(i32::try_from(day).map_err(|_| err(ErrorCode::Invalid))?)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    if spent.rows_affected() != 1 {
        return Err(err(ErrorCode::DoubleSpend));
    }
    let row = sqlx::query(
        "SELECT class, content, read_cap_hash, reads_left, expires_hour, expires_minute FROM objects WHERE id = $1 FOR UPDATE",
    )
    .bind(g.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    let read_cap: [u8; 32] = g.read_cap.try_into().map_err(|_| err(ErrorCode::Invalid))?;
    let found = match row {
        Some(row) => {
            let stored: Vec<u8> = row.try_get("read_cap_hash").map_err(db)?;
            let expires: i64 = row.try_get("expires_hour").map_err(db)?;
            let short: Option<i64> = row.try_get("expires_minute").map_err(db)?;
            let reads: i32 = row.try_get("reads_left").map_err(db)?;
            let expires_ms = match short {
                Some(minute) => u64::try_from(minute).map(|m| m.saturating_mul(60_000)),
                None => u64::try_from(expires).map(|h| h.saturating_mul(3_600_000)),
            };
            let alive = expires_ms.is_ok_and(|e| e > now_ms()) && reads > 0;
            // Same answer for a wrong capability and a missing object.
            if alive && ct_eq(&stored, &cap_hash(&read_cap)) {
                let class: i16 = row.try_get("class").map_err(db)?;
                let content: Vec<u8> = row.try_get("content").map_err(db)?;
                Some((class, content, reads))
            } else {
                None
            }
        }
        None => None,
    };
    let erased = matches!(found, Some((_, _, reads)) if reads <= 1);
    let answer = match found {
        Some((class, content, reads)) => {
            if reads <= 1 {
                sqlx::query("DELETE FROM objects WHERE id = $1").bind(g.id).execute(&mut *tx).await.map_err(db)?;
            } else {
                sqlx::query("UPDATE objects SET reads_left = reads_left - 1 WHERE id = $1")
                    .bind(g.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?;
            }
            let class = u8::try_from(class).map_err(|_| err(ErrorCode::Unavailable))?;
            let mut out = vec![0u8; OBJECT_MAX_LEN];
            let len = Object {
                id: g.id,
                class,
                content: &content,
            }
            .encode(&mut out)
            .map_err(|_| err(ErrorCode::Unavailable))?;
            out.truncate(len);
            Ok((op::OBJECT, out))
        }
        None => Err(err(ErrorCode::NotFound)),
    };
    tx.commit().await.map_err(db)?;
    if answer.is_ok() {
        poste.objects.served.fetch_add(1, Ordering::Relaxed);
        if erased {
            poste.objects.erased_at_last_read.fetch_add(1, Ordering::Relaxed);
        }
    }
    answer
}

async fn object_delete(poste: &Poste, body: &[u8]) -> Answer {
    let d = ObjectDelete::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    let cap: [u8; 32] = d.delete_cap.try_into().map_err(|_| err(ErrorCode::Invalid))?;
    let done = sqlx::query("DELETE FROM objects WHERE id = $1 AND delete_cap_hash = $2")
        .bind(d.id)
        .bind(&cap_hash(&cap)[..])
        .execute(&poste.pool)
        .await
        .map_err(|_| err(ErrorCode::Unavailable))?;
    if done.rows_affected() != 1 {
        return Err(err(ErrorCode::NotFound));
    }
    poste.objects.deleted.fetch_add(1, Ordering::Relaxed);
    let mut out = [0u8; OBJECT_DELETE_ACK_LEN];
    out.copy_from_slice(d.id);
    Ok((op::OBJECT_DELETE_ACK, out.to_vec()))
}

/// The latest signed checkpoint: a sender proves its deposits against it
/// (it does not receive its own items).
/// `CHECKPOINT_GET`: the latest checkpoint, or the final checkpoints of a
/// window of rotated epochs (16 at most, one query), oldest first, one
/// message each, the last one flagged `END`.
async fn checkpoints(poste: &Poste, rid: u64, body: &[u8]) -> Result<Vec<Vec<u8>>, (ErrorCode, u32)> {
    let get = CheckpointGet::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    if get.feed_id != poste.hub.settings().feed_id {
        return Err(err(ErrorCode::NotFound));
    }
    if get.epoch == LATEST_EPOCH {
        let snap = poste.hub.snapshot().await;
        let body = snap.checkpoint.encode().map_err(|_| err(ErrorCode::Unavailable))?;
        return Ok(vec![reply(op::CHECKPOINT, rid, &body).ok_or(err(ErrorCode::Unavailable))?]);
    }
    let finals = poste.hub.finals(get.epoch, get.window).await.map_err(|_| err(ErrorCode::Unavailable))?;
    one_per_message(op::CHECKPOINT, rid, &finals)
}

/// `bodies` as `code` records, one message each, the last one flagged
/// `END`; `NotFound` for none.
pub(super) fn one_per_message(code: u8, rid: u64, bodies: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, (ErrorCode, u32)> {
    let last = bodies.len().checked_sub(1).ok_or(err(ErrorCode::NotFound))?;
    bodies
        .iter()
        .enumerate()
        .map(|(i, body)| {
            let mut builder = MessageBuilder::new(Direction::ServerToClient);
            let flags = if i == last { Flags::end() } else { Flags::NONE };
            builder
                .push(code, flags, rid, body)
                .and_then(|()| builder.finish())
                .map_err(|_| err(ErrorCode::Unavailable))
        })
        .collect()
}

async fn proof(poste: &Poste, body: &[u8]) -> Answer {
    let r = ProofReq::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    if r.feed_id != poste.hub.settings().feed_id {
        return Err(err(ErrorCode::NotFound));
    }
    let hashes = poste
        .hub
        .proof(r.kind, r.epoch, r.size_a, r.size_b)
        .await
        .map_err(err)?;
    let mut out = [0u8; PROOF_MAX_LEN];
    let len = Proof::encode(r.kind, &hashes, &mut out).map_err(|_| err(ErrorCode::Invalid))?;
    Ok((op::PROOF, out[..len].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_object_lives_seven_days_at_most() {
        assert!(object_limits_allowed(0, 1));
        assert!(!object_limits_allowed(0, 2));
        assert!(object_limits_allowed(MAX_TTL_HOURS, MAX_READS));
        assert!(!object_limits_allowed(MAX_TTL_HOURS + 1, 1));
        assert!(!object_limits_allowed(1, MAX_READS + 1));
        assert!(!object_limits_allowed(1, 0));
    }
}

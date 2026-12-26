//! Account backup slots (moved to the anonymous
//! Poste): a slot is named by an id derived from the recovery words and
//! written with a capability derived from them; every chunk costs an
//! anonymous token. The Poste learns a slot's size class, version number
//! and day of last write, never whose it is. Versions only grow (an honest
//! Poste refuses a version not above the committed one; a dishonest one
//! is caught by the client when it knows a newer version).

use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::envelope::cap_hash;
use qxp_core::kdf::ct_eq;
use qxp_core::tokens::Context;
use qxp_wire::body::{
    BackupGet, BackupLog, BackupLogAck, BackupPart, BackupPut, BackupPutAck, ErrorCode, KeyRevoke, KeyRevokeAck, KtLookup, KtProof, KtPut, KtPutAck,
    BACKUP_DELETE_INDEX,
    BACKUP_PART_LEN,
};
use qxp_wire::op;
use sqlx::Row;

use super::Poste;
use crate::vitrine::{BackupVersionBody, ContactKeyBody, KeyRevocationBody, PublishError};

/// Outcomes of `BACKUP_LOG` or `KT_PUT` since start: counts only.
#[derive(Debug, Default)]
pub struct LogCounters {
    pub forwarded: AtomicU64,
    /// Missing, forged, stale or spent tokens.
    pub tokens_refused: AtomicU64,
    /// Refused by the Vitrine (bad signature, version not above, another
    /// commitment under a contact-key label).
    pub refused: AtomicU64,
}

type Answer = Result<(u8, Vec<u8>), (ErrorCode, u32)>;

fn err(code: ErrorCode) -> (ErrorCode, u32) {
    (code, 0)
}

fn db(_: sqlx::Error) -> (ErrorCode, u32) {
    err(ErrorCode::Unavailable)
}

async fn spend(tx: &mut sqlx::PgConnection, nonce: &[u8; 32], day: u32) -> Result<(), (ErrorCode, u32)> {
    let spent = sqlx::query("INSERT INTO spent_tokens (nonce, day) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(&nonce[..])
        .bind(i32::try_from(day).map_err(|_| err(ErrorCode::Invalid))?)
        .execute(tx)
        .await
        .map_err(db)?;
    if spent.rows_affected() == 1 {
        Ok(())
    } else {
        Err(err(ErrorCode::DoubleSpend))
    }
}

/// Ends a write refused before it wrote anything but the spent token,
/// which stays spent: one token never pays for repeated refused writes.
async fn refuse(tx: sqlx::Transaction<'_, sqlx::Postgres>, code: ErrorCode) -> Answer {
    tx.commit().await.map_err(db)?;
    Err(err(code))
}

/// One chunk of a new version, or the deletion of the slot.
pub(super) async fn put(poste: &Poste, body: &[u8]) -> Answer {
    let p = BackupPut::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    let (nonce, day) = poste.tokens.verify(Context::ObjectPut, p.token).await.map_err(err)?;
    let write_hash = cap_hash(&p.write_cap.try_into().map_err(|_| err(ErrorCode::Invalid))?);
    let slot: [u8; 32] = p.slot.try_into().map_err(|_| err(ErrorCode::Invalid))?;
    // A deletion frees room: never refused for a spent budget.
    let reservation = if p.index == BACKUP_DELETE_INDEX {
        None
    } else {
        Some(poste.store.reserve_backup(&poste.pool, p.chunk.len() as u64).await.map_err(err)?)
    };
    let mut tx = poste.pool.begin().await.map_err(db)?;
    spend(&mut tx, &nonce, day).await?;
    let row = sqlx::query("SELECT write_cap_hash, version FROM backups WHERE id = $1 FOR UPDATE")
        .bind(&slot[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    let committed = match &row {
        Some(row) => {
            let stored: Vec<u8> = row.try_get("write_cap_hash").map_err(db)?;
            if !ct_eq(&stored, &write_hash) {
                return refuse(tx, ErrorCode::Unauthorized).await;
            }
            row.try_get::<i64, _>("version").map_err(db)?
        }
        None => 0,
    };
    let today = i32::try_from(crate::today()).map_err(|_| err(ErrorCode::Unavailable))?;
    if p.index == BACKUP_DELETE_INDEX {
        if row.is_none() {
            return refuse(tx, ErrorCode::NotFound).await;
        }
        sqlx::query("DELETE FROM backups WHERE id = $1").bind(&slot[..]).execute(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)?;
        return Ok((op::BACKUP_SLOT_ACK, BackupPutAck { slot, committed: 0, done: true }.encode().to_vec()));
    }
    let version = i64::try_from(p.version).map_err(|_| err(ErrorCode::Invalid))?;
    if version <= committed {
        // Never back: the client learns the committed version.
        return refuse(tx, ErrorCode::Conflict).await;
    }
    if row.is_none() {
        sqlx::query("INSERT INTO backups (id, write_cap_hash, version, parts, updated_day) VALUES ($1, $2, 0, 0, $3)")
            .bind(&slot[..])
            .bind(&write_hash[..])
            .bind(today)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    }
    // One version in progress at a time: chunks of other pending versions
    // are dropped (a newer write replaces an interrupted one).
    sqlx::query("DELETE FROM backup_parts WHERE id = $1 AND version <> $2 AND version <> $3")
        .bind(&slot[..])
        .bind(version)
        .bind(committed)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    let parts = i16::from(p.parts);
    sqlx::query(
        "INSERT INTO backup_parts (id, version, parts, idx, content) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (id, version, idx) DO UPDATE SET content = EXCLUDED.content, parts = EXCLUDED.parts",
    )
    .bind(&slot[..])
    .bind(version)
    .bind(parts)
    .bind(i16::from(p.index))
    .bind(p.chunk)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    let have: i64 = sqlx::query("SELECT count(*) AS n FROM backup_parts WHERE id = $1 AND version = $2 AND parts = $3")
        .bind(&slot[..])
        .bind(version)
        .bind(parts)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?
        .try_get("n")
        .map_err(db)?;
    let done = have == i64::from(parts);
    let committed = if done {
        sqlx::query("UPDATE backups SET version = $2, parts = $3, updated_day = $4 WHERE id = $1")
            .bind(&slot[..])
            .bind(version)
            .bind(parts)
            .bind(today)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query("DELETE FROM backup_parts WHERE id = $1 AND version <> $2")
            .bind(&slot[..])
            .bind(version)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        version
    } else {
        committed
    };
    tx.commit().await.map_err(db)?;
    if let Some(reservation) = reservation {
        reservation.keep();
    }
    Ok((
        op::BACKUP_SLOT_ACK,
        BackupPutAck {
            slot,
            committed: u64::try_from(committed).map_err(|_| err(ErrorCode::Unavailable))?,
            done,
        }
        .encode()
        .to_vec(),
    ))
}

/// One chunk of the committed version.
pub(super) async fn get(poste: &Poste, body: &[u8]) -> Answer {
    let g = BackupGet::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    let (nonce, day) = poste.tokens.verify(Context::ObjectGet, g.token).await.map_err(err)?;
    let mut tx = poste.pool.begin().await.map_err(db)?;
    // Spent whatever the outcome: probing slots is never free.
    spend(&mut tx, &nonce, day).await?;
    let row = sqlx::query(
        "SELECT b.version, b.parts, b.updated_day, p.content FROM backups b
         JOIN backup_parts p ON p.id = b.id AND p.version = b.version
         WHERE b.id = $1 AND b.version > 0 AND p.idx = $2",
    )
    .bind(g.slot)
    .bind(i16::from(g.index))
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    let row = row.ok_or(err(ErrorCode::NotFound))?;
    let content: Vec<u8> = row.try_get("content").map_err(db)?;
    let mut out = [0u8; BACKUP_PART_LEN];
    BackupPart {
        slot: g.slot,
        version: u64::try_from(row.try_get::<i64, _>("version").map_err(db)?).map_err(|_| err(ErrorCode::Unavailable))?,
        parts: u8::try_from(row.try_get::<i16, _>("parts").map_err(db)?).map_err(|_| err(ErrorCode::Unavailable))?,
        index: g.index,
        day: u32::try_from(row.try_get::<i32, _>("updated_day").map_err(db)?).map_err(|_| err(ErrorCode::Unavailable))?,
        chunk: &content,
    }
    .encode(&mut out)
    .map_err(|_| err(ErrorCode::Unavailable))?;
    Ok((op::BACKUP_SLOT_PART, out.to_vec()))
}

/// Checks and spends the object-put token paying for a log append.
async fn spend_object_put(poste: &Poste, token: &[u8], counters: &LogCounters) -> Result<(), (ErrorCode, u32)> {
    let spent = async {
        let (nonce, day) = poste.tokens.verify(Context::ObjectPut, token).await.map_err(err)?;
        let mut tx = poste.pool.begin().await.map_err(db)?;
        spend(&mut tx, &nonce, day).await?;
        tx.commit().await.map_err(db)
    }
    .await;
    if let Err(e) = &spent {
        if e.0 != ErrorCode::Unavailable {
            counters.tokens_refused.fetch_add(1, Ordering::Relaxed);
        }
    }
    spent
}

/// A backup version for the Vitrine log. The token is checked and spent
/// here, in the one spent-token registry; the Vitrine checks the signature
/// and that the version is above every one logged for its id.
pub(super) async fn log(poste: &Poste, body: &[u8]) -> Answer {
    let l = BackupLog::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    spend_object_put(poste, l.token, &poste.backup_log).await?;
    let version = BackupVersionBody {
        public_key: B64.encode(l.public_key),
        version: l.version,
        blob_sha256: B64.encode(l.blob_sha256),
        signature: B64.encode(l.signature),
    };
    match poste.vitrine.backup_version(&version).await {
        Ok(index) => {
            poste.backup_log.forwarded.fetch_add(1, Ordering::Relaxed);
            Ok((op::BACKUP_LOG_ACK, BackupLogAck { index }.encode().to_vec()))
        }
        Err(PublishError::Internal) => Err(err(ErrorCode::Unavailable)),
        Err(refusal) => {
            poste.backup_log.refused.fetch_add(1, Ordering::Relaxed);
            Err(err(if refusal == PublishError::Conflict { ErrorCode::Conflict } else { ErrorCode::Invalid }))
        }
    }
}

/// A contact-key entry for the next key-transparency epoch. Label and
/// commitment are opaque here; the Vitrine keeps the first entry under a
/// label.
pub(super) async fn kt_put(poste: &Poste, body: &[u8]) -> Answer {
    let k = KtPut::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    spend_object_put(poste, k.token, &poste.kt_log).await?;
    let entry = ContactKeyBody {
        label: B64.encode(k.label),
        commitment: B64.encode(k.commitment),
    };
    match poste.vitrine.contact_key(&entry).await {
        Ok(epoch) => {
            poste.kt_log.forwarded.fetch_add(1, Ordering::Relaxed);
            Ok((op::KT_PUT_ACK, KtPutAck { epoch }.encode().to_vec()))
        }
        Err(PublishError::Internal) => Err(err(ErrorCode::Unavailable)),
        Err(refusal) => {
            poste.kt_log.refused.fetch_add(1, Ordering::Relaxed);
            Err(err(if refusal == PublishError::Conflict { ErrorCode::Conflict } else { ErrorCode::Invalid }))
        }
    }
}

/// A contact-key revocation for the Vitrine's key-transparency map; the
/// Vitrine checks that the key signed it.
pub(super) async fn key_revoke(poste: &Poste, body: &[u8]) -> Answer {
    let r = KeyRevoke::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    spend_object_put(poste, r.token, &poste.revocation_log).await?;
    let revocation = KeyRevocationBody {
        contact_key: B64.encode(r.contact_key),
        signature: B64.encode(r.signature),
    };
    match poste.vitrine.key_revocation(&revocation).await {
        Ok(epoch) => {
            poste.revocation_log.forwarded.fetch_add(1, Ordering::Relaxed);
            Ok((op::KEY_REVOKE_ACK, KeyRevokeAck { epoch }.encode().to_vec()))
        }
        Err(PublishError::Internal) => Err(err(ErrorCode::Unavailable)),
        Err(_) => {
            poste.revocation_log.refused.fetch_add(1, Ordering::Relaxed);
            Err(err(ErrorCode::Invalid))
        }
    }
}

/// A key-transparency lookup, answered with the Vitrine's proof. Free: it
/// costs the Vitrine one walk down the map.
pub(super) async fn kt_lookup(poste: &Poste, body: &[u8]) -> Answer {
    let lookup = KtLookup::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    let (epoch, proof) = poste.vitrine.kt_proof(&lookup.label).await.map_err(|_| err(ErrorCode::Unavailable))?;
    let answer = KtProof { epoch, proof: &proof }.encode().map_err(|_| err(ErrorCode::Unavailable))?;
    Ok((op::KT_PROOF, answer))
}

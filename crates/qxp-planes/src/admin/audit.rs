//! Append-only log of admin actions:
//! each entry is chained to the previous one by hash and signed by the
//! server audit key. Times are hours.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::sig::{MlDsa65Key, MlDsa65Public};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

use crate::{PlaneError, PlaneResult};

pub const AUDIT_CONTEXT: &[u8] = b"qxp/admin-audit/v1";
pub const AUDIT_KEY_FILE: &str = "admin-audit.key";
/// Most entries in one listing.
pub const MAX_LIST: i64 = 1_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub hour: u64,
    /// SHA-256 of the operator's public key, hex.
    pub operator: String,
    pub action: String,
    /// JSON of the action's public parameters.
    pub detail: String,
    /// Hash of the previous entry (zero for the first), hex.
    pub prev: String,
    pub signature: String,
}

/// The signed bytes of an entry.
#[must_use]
pub fn entry_message(seq: u64, hour: u64, operator: &[u8; 32], action: &str, detail: &str, prev: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(128 + detail.len());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(&hour.to_be_bytes());
    m.extend_from_slice(operator);
    m.extend_from_slice(prev);
    m.extend_from_slice(&u16::try_from(action.len()).unwrap_or(u16::MAX).to_be_bytes());
    m.extend_from_slice(action.as_bytes());
    m.extend_from_slice(&u32::try_from(detail.len()).unwrap_or(u32::MAX).to_be_bytes());
    m.extend_from_slice(detail.as_bytes());
    m
}

/// Hash of an entry, the `prev` of the next one.
#[must_use]
pub fn entry_hash(message: &[u8], signature: &[u8]) -> [u8; 32] {
    qxp_core::kdf::sha256(&[message, signature])
}

/// Checks a whole log from its first entry: chain, signatures, sequence.
pub fn verify_chain(public: &MlDsa65Public, entries: &[AuditEntry]) -> Result<(), String> {
    let mut prev = [0u8; 32];
    for (i, e) in entries.iter().enumerate() {
        let operator: [u8; 32] = hex::decode(&e.operator).ok().and_then(|b| b.try_into().ok()).ok_or("operator")?;
        let signature = B64.decode(&e.signature).map_err(|_| "signature encoding")?;
        if e.seq != i as u64 || e.prev != hex::encode(prev) {
            return Err(format!("entry {i}: chain broken"));
        }
        let message = entry_message(e.seq, e.hour, &operator, &e.action, &e.detail, &prev);
        public.verify(&message, AUDIT_CONTEXT, &signature).map_err(|_| format!("entry {i}: bad signature"))?;
        prev = entry_hash(&message, &signature);
    }
    Ok(())
}

/// A head of the log as published in the Vitrine log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditHead {
    pub size: u64,
    pub head: [u8; 32],
}

/// Checks `entries` (from the first) and that their first `published.size`
/// entries end at the published head.
pub fn verify_against(public: &MlDsa65Public, entries: &[AuditEntry], published: &AuditHead) -> Result<(), String> {
    verify_chain(public, entries)?;
    let n = usize::try_from(published.size).map_err(|_| "size")?;
    let covered = entries.get(..n).ok_or("the log is shorter than its published head")?;
    if head_of(covered)? != published.head {
        return Err("the log does not end at its published head".into());
    }
    Ok(())
}

/// Hash of the last of `entries` (zero for none), without checking
/// signatures.
fn head_of(entries: &[AuditEntry]) -> Result<[u8; 32], String> {
    let mut prev = [0u8; 32];
    for e in entries {
        let operator: [u8; 32] = hex::decode(&e.operator).ok().and_then(|b| b.try_into().ok()).ok_or("operator")?;
        let signature = B64.decode(&e.signature).map_err(|_| "signature encoding")?;
        prev = entry_hash(&entry_message(e.seq, e.hour, &operator, &e.action, &e.detail, &prev), &signature);
    }
    Ok(prev)
}

pub struct AuditLog {
    pool: PgPool,
    key: MlDsa65Key,
    /// One append at a time: each needs the hash of the last.
    append: tokio::sync::Mutex<()>,
}

impl AuditLog {
    #[must_use]
    pub fn new(pool: PgPool, key: MlDsa65Key) -> Self {
        Self {
            pool,
            key,
            append: tokio::sync::Mutex::new(()),
        }
    }

    #[must_use]
    pub fn public(&self) -> [u8; qxp_core::sig::MLDSA65_PK_LEN] {
        self.key.public()
    }

    /// The current head: entry count and hash of the last entry.
    pub async fn head(&self) -> PlaneResult<AuditHead> {
        let (size, head) = self.last().await?;
        Ok(AuditHead { size, head })
    }

    pub async fn append(&self, operator: &[u8; 32], action: &str, detail: &serde_json::Value) -> PlaneResult<u64> {
        let detail = detail.to_string();
        let _one = self.append.lock().await;
        let (seq, prev) = self.last().await?;
        let hour = crate::now_ms() / 3_600_000;
        let signature = self.key.sign(&entry_message(seq, hour, operator, action, &detail, &prev), AUDIT_CONTEXT)?;
        sqlx::query(
            "INSERT INTO admin_audit (position, hour, operator, action, detail, prev, signature) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(crate::i64_of(seq)?)
        .bind(crate::i64_of(hour)?)
        .bind(&operator[..])
        .bind(action)
        .bind(&detail)
        .bind(&prev[..])
        .bind(&signature[..])
        .execute(&self.pool)
        .await?;
        Ok(seq)
    }

    /// The next sequence number and the hash of the last entry.
    async fn last(&self) -> PlaneResult<(u64, [u8; 32])> {
        let last = sqlx::query("SELECT position, hour, operator, action, detail, prev, signature FROM admin_audit ORDER BY position DESC LIMIT 1")
            .fetch_optional(&self.pool)
            .await?;
        Ok(match last {
            None => (0, [0u8; 32]),
            Some(r) => {
                let seq = crate::u64_of(r.try_get("position")?)?;
                let operator: [u8; 32] = r
                    .try_get::<Vec<u8>, _>("operator")?
                    .try_into()
                    .map_err(|_| PlaneError::State("audit operator"))?;
                let prev: [u8; 32] =
                    r.try_get::<Vec<u8>, _>("prev")?.try_into().map_err(|_| PlaneError::State("audit prev"))?;
                let message = entry_message(
                    seq,
                    crate::u64_of(r.try_get("hour")?)?,
                    &operator,
                    &r.try_get::<String, _>("action")?,
                    &r.try_get::<String, _>("detail")?,
                    &prev,
                );
                (seq + 1, entry_hash(&message, &r.try_get::<Vec<u8>, _>("signature")?))
            }
        })
    }

    /// Entries from `from`, at most [`MAX_LIST`].
    pub async fn list(&self, from: u64) -> PlaneResult<Vec<AuditEntry>> {
        let rows = sqlx::query(
            "SELECT position, hour, operator, action, detail, prev, signature FROM admin_audit WHERE position >= $1 ORDER BY position LIMIT $2",
        )
        .bind(crate::i64_of(from)?)
        .bind(MAX_LIST)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(AuditEntry {
                    seq: crate::u64_of(r.try_get("position")?)?,
                    hour: crate::u64_of(r.try_get("hour")?)?,
                    operator: hex::encode(r.try_get::<Vec<u8>, _>("operator")?),
                    action: r.try_get("action")?,
                    detail: r.try_get("detail")?,
                    prev: hex::encode(r.try_get::<Vec<u8>, _>("prev")?),
                    signature: B64.encode(r.try_get::<Vec<u8>, _>("signature")?),
                })
            })
            .collect()
    }
}

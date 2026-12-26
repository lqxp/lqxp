//! Key-transparency map of the Vitrine (`qxp_core::ktmap`). Contact-key
//! entries wait in `kt_entries` until an epoch closes: the pending labels
//! go into the map and its root is appended to the log as one `KtMap`
//! entry, so clients download one entry per epoch instead of every
//! contact key. Witnesses replay each epoch from `GET kt-epoch` before
//! they cosign the head that logs its root.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::ktmap::{KtMap, MapProof};
use qxp_core::translog::{kt_put_label, LabelKind, LogEntry, MAX_LIST};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::MutexGuard;

use super::{CheckedEntry, KtEpochJson, PublishError, Vitrine};
use crate::db::LogLock;
use crate::{i64_of, PlaneError, PlaneResult};

/// Most labels one epoch adds (the rest wait for the next one).
pub const MAX_KT_EPOCH: i64 = 50_000;
/// How often an epoch closes when labels are pending.
pub const KT_EPOCH_INTERVAL: Duration = Duration::from_secs(3_600);

/// The map as of the latest epoch in the log.
#[derive(Default)]
pub(super) struct KtMapState {
    pub map: KtMap,
    pub epoch: u64,
    /// The map may hold the labels of an epoch that was not logged, or miss
    /// those of one that was: [`Vitrine::fresh_kt`] reads it again.
    pub stale: bool,
}

/// `POST /v2/vitrine/contact-key` (base64 fields).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactKeyBody {
    pub label: String,
    pub commitment: String,
}

/// `POST /v2/vitrine/kt-proof` (Poste only): a label, base64.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KtProofQuery {
    pub label: String,
}

/// Answer of `POST /v2/vitrine/kt-proof`: the map epoch and the encoded
/// proof, base64.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KtProofJson {
    pub epoch: u64,
    pub proof: String,
}


#[derive(Deserialize)]
pub(super) struct KtEpochQuery {
    epoch: u64,
    #[serde(default)]
    from: u64,
}

fn label_of(bytes: &[u8]) -> PlaneResult<[u8; 32]> {
    bytes.try_into().map_err(|_| PlaneError::State("kt entry length"))
}

impl Vitrine {
    /// Rebuilds the map from the entries of closed epochs and checks it
    /// against the latest `KtMap` entry of the log.
    pub(super) async fn load_kt_map(&self, last_logged: Option<(u64, u64, [u8; 32])>) -> PlaneResult<KtMapState> {
        let rows = sqlx::query("SELECT label, commitment FROM kt_entries WHERE epoch IS NOT NULL ORDER BY epoch, label")
            .fetch_all(&self.pool)
            .await?;
        let mut state = KtMapState::default();
        for row in rows {
            let label = label_of(&row.try_get::<Vec<u8>, _>("label")?)?;
            let commitment = label_of(&row.try_get::<Vec<u8>, _>("commitment")?)?;
            state.map.insert(&label, &commitment).map_err(|_| PlaneError::State("kt label twice"))?;
        }
        match last_logged {
            Some((epoch, count, root)) if count == state.map.len() && root == state.map.root() => state.epoch = epoch,
            None if state.map.is_empty() => {}
            _ => return Err(PlaneError::State("kt map does not match the log")),
        }
        Ok(state)
    }

    /// The map of the latest epoch in the log, read again from the database
    /// after an epoch whose outcome is unknown.
    pub(super) async fn fresh_kt(&self) -> PlaneResult<MutexGuard<'_, KtMapState>> {
        let mut kt = self.kt.lock().await;
        if kt.stale {
            let last = {
                let mut state = self.state.lock().await;
                self.settle(&mut state).await?;
                super::last_kt_map(&state.tree)
            };
            // No other epoch closes meanwhile: `kt` is held.
            *kt = self.load_kt_map(last).await?;
        }
        Ok(kt)
    }

    /// Takes a contact-key entry for the next epoch. The first commitment
    /// under a label is kept: the same one again is accepted, another is
    /// a conflict (the owner of the label is told). Returns the current
    /// epoch; the entry is in a later one. Only client labels
    /// ([`kt_put_label`]) are taken.
    pub async fn put_contact_key(&self, label: &[u8; 32], commitment: &[u8; 32]) -> Result<u64, PublishError> {
        self.put_label(LabelKind::Client, label, commitment).await
    }

    /// Takes a label of `kind`, whose authority the caller has checked; a
    /// label with the first bits of another kind is refused.
    pub(super) async fn put_label(&self, kind: LabelKind, label: &[u8; 32], commitment: &[u8; 32]) -> Result<u64, PublishError> {
        if LabelKind::of(label) != kind {
            return Err(PublishError::Invalid);
        }
        // Nothing is taken while the outcome of a publication is unknown.
        let mut state = self.state.lock().await;
        self.settle(&mut state).await.map_err(|_| PublishError::Internal)?;
        let mut tx = self.pool.begin().await.map_err(|_| PublishError::Internal)?;
        LogLock::Vitrine.settle(&mut tx).await.map_err(|_| PublishError::Internal)?;
        let inserted = sqlx::query("INSERT INTO kt_entries (label, commitment) VALUES ($1, $2) ON CONFLICT (label) DO NOTHING")
            .bind(&label[..])
            .bind(&commitment[..])
            .execute(&mut *tx)
            .await
            .map_err(|_| PublishError::Internal)?;
        if inserted.rows_affected() == 0 {
            let row = sqlx::query("SELECT commitment FROM kt_entries WHERE label = $1")
                .bind(&label[..])
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| PublishError::Internal)?;
            let kept: Vec<u8> = row.try_get("commitment").map_err(|_| PublishError::Internal)?;
            if !qxp_core::kdf::ct_eq(&kept, commitment) {
                self.kt_log.conflicts.fetch_add(1, Ordering::Relaxed);
                return Err(PublishError::Conflict);
            }
        } else {
            tx.commit().await.map_err(|_| PublishError::Internal)?;
            self.kt_log.appended.fetch_add(1, Ordering::Relaxed);
        }
        // Before the map: an epoch that closes takes the map, then the log.
        drop(state);
        Ok(self.kt.lock().await.epoch)
    }

    /// Closes an epoch if labels are pending: adds them to the map and
    /// logs the new root. Returns the new epoch.
    pub async fn close_kt_epoch(&self) -> Result<Option<u64>, PublishError> {
        let mut kt = self.fresh_kt().await.map_err(|e| {
            tracing::error!(error = %e, "kt map not read again");
            PublishError::Internal
        })?;
        let rows = sqlx::query("SELECT label, commitment FROM kt_entries WHERE epoch IS NULL ORDER BY label LIMIT $1")
            .bind(MAX_KT_EPOCH)
            .fetch_all(&self.pool)
            .await
            .map_err(|_| PublishError::Internal)?;
        if rows.is_empty() {
            return Ok(None);
        }
        let pending = rows
            .iter()
            .map(|row| {
                let label = label_of(&row.try_get::<Vec<u8>, _>("label")?)?;
                Ok((label, label_of(&row.try_get::<Vec<u8>, _>("commitment")?)?))
            })
            .collect::<PlaneResult<Vec<_>>>()
            .map_err(|_| PublishError::Internal)?;
        let epoch = kt.epoch + 1;
        // Until the root of the map with these labels is logged.
        kt.stale = true;
        let index = self.append_kt_epoch(&mut kt.map, epoch, &pending).await.inspect_err(|e| {
            tracing::error!(epoch, ?e, "kt epoch not logged");
        })?;
        kt.stale = false;
        kt.epoch = epoch;
        drop(kt);
        self.kt_log.epochs.fetch_add(1, Ordering::Relaxed);
        self.await_local_cosignature(index + 1).await;
        Ok(Some(epoch))
    }

    async fn append_kt_epoch(&self, map: &mut KtMap, epoch: u64, pending: &[([u8; 32], [u8; 32])]) -> Result<u64, PublishError> {
        for (label, commitment) in pending {
            map.insert(label, commitment).map_err(|_| PublishError::Internal)?;
        }
        let entry = LogEntry::KtMap { epoch, count: map.len(), root: map.root() };
        let checked = CheckedEntry {
            decoded: entry.clone(),
            context: None,
            day: None,
            generation: None,
            backup: None,
            kt_epoch: Some((
                i64::try_from(epoch).map_err(|_| PublishError::Internal)?,
                pending.iter().map(|(l, _)| l.to_vec()).collect(),
            )),
            kt_pending: None,
        };
        let indices = self.append_checked(&[entry.encode()], vec![checked]).await?;
        indices.first().copied().ok_or(PublishError::Internal)
    }

    /// Proof of what the latest map holds under `label`.
    pub async fn kt_proof(&self, label: &[u8; 32]) -> PlaneResult<(u64, MapProof)> {
        let kt = self.fresh_kt().await?;
        Ok((kt.epoch, kt.map.prove(label)))
    }

    /// Entries `epoch` added, ordered by label, from the `from`-th.
    pub async fn kt_epoch(&self, epoch: u64, from: u64) -> PlaneResult<KtEpochJson> {
        let rows = sqlx::query("SELECT label, commitment FROM kt_entries WHERE epoch = $1 ORDER BY label OFFSET $2 LIMIT $3")
            .bind(i64_of(epoch)?)
            .bind(i64_of(from)?)
            .bind(i64_of(MAX_LIST)?)
            .fetch_all(&self.pool)
            .await?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let mut bytes = row.try_get::<Vec<u8>, _>("label")?;
            bytes.extend_from_slice(&row.try_get::<Vec<u8>, _>("commitment")?);
            entries.push(B64.encode(bytes));
        }
        Ok(KtEpochJson { entries })
    }

    /// Closes an epoch every [`KT_EPOCH_INTERVAL`] until the process exits.
    pub async fn run_kt_epochs(self: Arc<Self>) {
        let mut ticker = tokio::time::interval(KT_EPOCH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(e) = self.close_kt_epoch().await {
                tracing::warn!(?e, "kt epoch not closed");
            }
        }
    }
}

pub(super) async fn put_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Json(body): Json<ContactKeyBody>) -> Response {
    if !v.authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let decode = |text: &str| B64.decode(text.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok());
    let (Some(label), Some(commitment)) = (decode(&body.label), decode(&body.commitment)) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // Whatever label the client chose, it reaches no revocation or release
    // label.
    match v.put_contact_key(&kt_put_label(&label), &commitment).await {
        Ok(epoch) => Json(serde_json::json!({ "epoch": epoch })).into_response(),
        Err(PublishError::Conflict) => StatusCode::CONFLICT.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// Behind the publish secret: lookups come from the Poste, so that no
/// label shows in a URL or next to a client address.
pub(super) async fn proof_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Json(body): Json<KtProofQuery>) -> Response {
    if !v.authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(label) = B64.decode(body.label.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok((epoch, proof)) = v.kt_proof(&label).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    Json(KtProofJson { epoch, proof: B64.encode(proof.encode()) }).into_response()
}

pub(super) async fn epoch_handler(State(v): State<Arc<Vitrine>>, headers: HeaderMap, Query(q): Query<KtEpochQuery>) -> Response {
    let Some(_lookup) = v.public_lookup(&headers).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match v.kt_epoch(q.epoch, q.from).await {
        Ok(answer) => Json(answer).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

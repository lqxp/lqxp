//! Reports, for the admin device that asks: its own sealed copies, opened
//! on the device ([`qxp_core::report`]). The journal names no report.

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

use super::{Admin, Fail, Operator, Reply};
use crate::poste::reports::Waiting;
use crate::PlaneResult;

impl Admin {
    /// Only today's admins read reports: the copies of a removed one are
    /// erased.
    pub async fn refresh_report_readers(&self) -> PlaneResult<u64> {
        self.poste.keep_report_readers(&self.verifier.key_ids()).await
    }
}

/// The key with which the asking device reads reports, raw. Its app may
/// send it at every visit: only a new one is journaled, by its short code.
pub(super) async fn put_key(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>, key: Bytes) -> Result<Response, Fail> {
    if admin.poste.set_report_reader(&op.0, &key).await?.ok_or(Fail::Bad("not a report key"))? {
        admin.record(op, "report.reader", json!({ "code": qxp_core::report::reader_code(&key) })).await?;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct Before {
    before: Option<u64>,
}

/// A page of the asker's copies ([`qxp_core::report::ReportPage`], raw).
pub(super) async fn list(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>, Query(q): Query<Before>) -> Result<Response, Fail> {
    let page = admin.poste.report_page(&op.0, q.before, admin.config.report_retention_days).await?;
    Ok(page.encode().map_err(|_| Fail::Internal)?.into_response())
}

pub(super) async fn waiting(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>) -> Reply<Waiting> {
    Ok(Json(admin.poste.reports_waiting(&op.0).await?))
}

#[derive(Serialize, Deserialize)]
pub struct Mark {
    pub done: bool,
}

/// "Done" is a note of the device to itself: not journaled, nothing
/// changes for the other admins.
pub(super) async fn mark(
    State(admin): State<Arc<Admin>>,
    Extension(op): Extension<Operator>,
    Path(id): Path<u64>,
    Json(m): Json<Mark>,
) -> Result<Response, Fail> {
    if !admin.poste.mark_report(&op.0, id, m.done).await? {
        return Err(Fail::NotFound);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub(super) async fn erase(State(admin): State<Arc<Admin>>, Extension(op): Extension<Operator>, Path(id): Path<u64>) -> Result<Response, Fail> {
    if !admin.poste.erase_report(&op.0, id).await? {
        return Err(Fail::NotFound);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

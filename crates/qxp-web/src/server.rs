//! HTTP router of the web client (in the `qxp` binary): the web client under `/app/*` plus two public
//! read-only routes.
//!
//! * `GET /healthz`: readiness probe (`ok`), no detail.
//! * `GET /status`: public node status for the showcase site. It carries no
//!   counter at all (live counts let an observer of a small
//!   node correlate one person's connections), only the server version and
//!   the latest published app version.

use axum::{
    extract::State,
    http::{header, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::Serialize;
use tower_http::cors::{Any, CorsLayer};

use crate::web::{serve, SharedWebState};

/// Body of `GET /status`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeStatus {
    pub ok: bool,
    pub status: &'static str,
    pub version: &'static str,
    /// Latest published app version, empty when not configured.
    pub latest_version: String,
}

/// The whole application.
pub fn router(web: SharedWebState) -> Router {
    let public = Router::new()
        .route("/healthz", get(healthz))
        .route("/status", get(status))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([Method::GET, Method::OPTIONS])
                .allow_headers([header::CONTENT_TYPE]),
        )
        .with_state(web.clone());
    Router::new().merge(public).merge(serve::router(web))
}

async fn healthz() -> Response {
    (StatusCode::OK, [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))], "ok").into_response()
}

async fn status(State(web): State<SharedWebState>) -> Response {
    let latest_version = web
        .config()
        .network
        .latest_version
        .as_deref()
        .and_then(crate::web::version::normalize)
        .unwrap_or_default();
    let body = NodeStatus {
        ok: true,
        status: "online",
        version: env!("CARGO_PKG_VERSION"),
        latest_version,
    };
    ([(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"))], Json(body)).into_response()
}

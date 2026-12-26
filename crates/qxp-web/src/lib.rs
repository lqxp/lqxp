//! `qxp-web`: the web server of QxChat (a library of the `qxp` binary).
//!
//! It verifies, installs and serves the signed web client release under
//! `/app/*` ([`web`]), with the production security headers (CSP, COOP,
//! CORP, Permissions-Policy, HSTS), the JSON runtime configuration including
//! the qxp.2 section (`/app/runtime-config.json`), the release transparency
//! document (`/app/.well-known/qxchat-web.json`), a health probe
//! (`/healthz`) and a public node status (`/status`).
//!
//! It holds no account, message or client address: the qxp.2 protocol is
//! served by the planes (Guichet, Poste, Vitrine) of the same `qxp` binary
//! and process ([`cli`]). No handler can read a
//! client address (no `ConnectInfo`), and nothing is logged per request.

// Tests may unwrap and panic; production code may not (workspace lints).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod cli;
pub mod config;
pub mod server;
pub mod startup;
pub mod web;

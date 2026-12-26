//! Shared core of the `qxp.2` protocol, compiled natively (server, native
//! clients, tests) and to WebAssembly (web client worker). Everything that
//! must behave identically on every side lives here: framing (via
//! `qxp-wire`), MLS, envelopes and labels, feed verification, tokens, the
//! inner Noise channel and OPAQUE.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod admin;
pub mod appvault;
pub mod attachment;
pub mod backup;
pub mod badge;
pub mod badge_look;
pub mod bundle;
pub mod call;
pub mod channel;
pub mod checkpoint;
pub mod client;
pub mod content;
pub mod envelope;
pub mod error;
pub mod feed;
pub mod group;
pub mod household;
pub mod identity;
pub mod invitecode;
pub mod kdf;
pub mod ker;
pub mod ktmap;
pub mod label;
pub mod merkle;
pub mod mls;
pub mod message_id;
pub mod model;
pub mod noise;
pub mod opaque;
pub mod pow;
pub mod proto;
pub mod qr;
pub mod recovery;
pub mod release;
pub mod report;
pub mod seams;
pub mod search;
pub mod sig;
pub mod signal;
pub mod signedconfig;
pub mod tokens;
pub mod translog;
#[cfg(not(target_arch = "wasm32"))]
pub mod update;

pub use error::{CoreError, Result};

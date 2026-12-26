//! Web client served under `/app/*`.
//!
//! * [`release`]: signed archive, verified, extracted into
//!   `web/releases/<sha256>/`, served from memory ([`bundle`]).
//! * [`serve`]: HTTP layer and security headers; [`runtime_config`]: the
//!   JSON configuration handed to the client.

mod archive;
pub mod bundle;
mod error;
pub mod manifest;
pub mod pqsig;
pub mod qxp2;
pub mod release;
pub mod runtime_config;
pub mod serve;
pub mod version;

pub use error::{WebError, WebFailureKind};
pub use serve::{SharedWebState, WebContent, WebState};

#[cfg(test)]
mod release_tests;
#[cfg(test)]
mod serve_tests;
#[cfg(test)]
pub mod test_support;

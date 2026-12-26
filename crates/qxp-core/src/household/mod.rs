//! Multi-device: one MLS leaf per device in every group (RFC 9420 only, no
//! virtual clients), the household as the MLS group of one user's devices,
//! per-conversation device certificates signed by the contact key, and the
//! pairing of a new device.
//!
//! Not wired into [`crate::client`] yet beyond the feed parcels
//! ([`crate::client::Client::post_parcel`]), the conversations kept in
//! the account backup
//! ([`crate::client::Client::keep_household_conversation`]), the shared
//! Guichet session and the transfer to a new device ([`sync`]), and the
//! restore notice ([`crate::client::Client::process_device_group`]); the persisted
//! formats are the authority device's replay records
//! ([`enrol::Issuer::records`], [`delegate::Delegator::records`]).

pub mod cert;
pub mod delegate;
pub mod enrol;
pub mod group;
pub mod pairing;
pub mod post;
pub mod restore;
pub mod sync;
pub mod web;

#[cfg(test)]
mod delegate_tests;
#[cfg(test)]
mod enrol_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod web_tests;

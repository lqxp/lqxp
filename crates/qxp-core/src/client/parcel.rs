//! Parcels: deposits under labels derived outside the client's own
//! conversations (the household, [`crate::household::post`]). The client
//! watches those labels on its feed connection like any other, and keeps
//! what arrives, opened and covered by a verified checkpoint, until the
//! caller takes it. Memory only: the caller watches its labels again after
//! a restart.

use super::state::{DepositKind, SealRef};
use super::Client;
use crate::envelope::open_envelope;
use crate::feed::VerifiedItem;
use crate::household::post::Parcel;
use crate::label::EpochKeys;
use crate::tokens::Context;
use crate::{CoreError, Result};

/// Received parcels kept until taken; more are refused and counted.
pub const MAX_PARCELS: usize = 256;
/// Parcel label keys watched at once.
pub const MAX_PARCEL_WATCHES: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedParcel {
    pub label: [u8; 32],
    pub payload: Vec<u8>,
    /// Position in the feed: parcels are taken in feed order.
    pub seq: u64,
}

impl Client {
    /// Seals the parcel into an envelope and deposits it in creation order
    /// with the client's other deposits (queued without a token until the
    /// next refill, as messages are).
    pub async fn post_parcel(&mut self, parcel: &Parcel) -> Result<()> {
        let token = match self.take_token_entry(Context::Deposit).await {
            Ok(entry) => entry.token,
            Err(CoreError::NoToken) => Vec::new(),
            Err(e) => return Err(e),
        };
        let now = self.now();
        let seal = SealRef::Parcel { keys: parcel.keys.clone() };
        self.queue_deposit(seal, parcel.payload.clone(), DepositKind::Parcel, token, now).await?;
        Ok(())
    }

    /// Watches the label keys of `keys` from the next feed update (memory
    /// only; keys already watched are kept once).
    pub fn watch_parcels(&mut self, keys: &[EpochKeys]) -> Result<()> {
        let fresh: Vec<&EpochKeys> = keys.iter().filter(|k| !self.parcel_watch.contains(k)).collect();
        if self.parcel_watch.len() + fresh.len() > MAX_PARCEL_WATCHES {
            return Err(CoreError::TooLarge);
        }
        self.parcel_watch.extend(fresh.into_iter().cloned());
        self.entry_maps.clear();
        Ok(())
    }

    #[must_use]
    pub fn parcels_waiting(&self) -> usize {
        self.parcels.len()
    }

    /// Parcels received since the last call, in feed order.
    pub fn take_parcels(&mut self) -> Vec<ReceivedParcel> {
        std::mem::take(&mut self.parcels)
    }

    pub(super) fn on_parcel(&mut self, keys: &EpochKeys, item: &VerifiedItem) -> Result<()> {
        // Someone else's envelope in the bucket: counted.
        let Ok(payload) = keys.envelope_key(&item.label).and_then(|key| open_envelope(&key, &item.label, &item.envelope[..])) else {
            self.drops.wrong_key += 1;
            return Ok(());
        };
        if self.parcels.len() >= MAX_PARCELS {
            self.drops.parcels_overflow += 1;
            return Ok(());
        }
        self.parcels.push(ReceivedParcel { label: item.label, payload, seq: item.seq });
        Ok(())
    }
}

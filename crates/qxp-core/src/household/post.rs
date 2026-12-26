//! Household messages over the feed. Each MLS message of the household
//! rides one feed deposit under a label of the household epoch, sealed
//! with that label's single-use key: the message itself when it fits the
//! envelope, otherwise the pointer to a household bundle (chunked objects).
//! The Poste sees one anonymous 4 096-byte deposit either way, and objects
//! only for the large ones.
//!
//! Labels are slot labels of the household epoch ([`crate::label`]), as
//! in conversations: the epoch's label keys come from the household's MLS
//! exporter, and the client seals each parcel under a label of the slot it
//! is sent in. A message in flight across a household commit is lost and
//! sent again by the enrolment step that waits for it.
//!
//! Keys rotate with the epoch.

use super::group::DeviceGroup;
use crate::bundle::{self, Audience, BundleKind, Carried, ReplicaCount, ReplicaIndex};
use crate::envelope::ENVELOPE_PAYLOAD_MAX;
use crate::label::EpochKeys;
use crate::mls::Provider;
use crate::seams::Poste;
use crate::{CoreError, Result};

/// Bundles of the household are kept as long as the feed keeps items.
const BUNDLE_TTL_HOURS: u16 = 168;
/// Bytes of the sender's leaf at the start of a parcel.
const LEAF_LEN: usize = 4;
/// A household never has more devices than the small label class holds.
const SMALL_CLASS: usize = usize::MAX;

/// One deposit to make: the label keys it is sealed under (at the slot it
/// is sent in) and the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parcel {
    pub keys: EpochKeys,
    pub payload: Vec<u8>,
}

/// The household's label keys on one device.
#[derive(Default)]
pub struct Mailbox {
    /// Keys of the current epoch, once asked.
    current: Option<EpochKeys>,
    /// Keys of the previous epoch.
    past: Option<EpochKeys>,
    /// The current keys were returned by [`Self::watch`].
    watched: bool,
}

impl Mailbox {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn follow_epoch(&mut self, group: &DeviceGroup, provider: &Provider) -> Result<&EpochKeys> {
        if self.current.as_ref().is_none_or(|k| k.epoch != group.epoch()) {
            let keys = group.epoch_keys(provider, SMALL_CLASS)?;
            self.past = self.current.replace(keys);
            self.watched = false;
        }
        self.current.as_ref().ok_or(CoreError::State("household keys"))
    }

    /// The leaf that sent a parcel under `label` in the previous epoch
    /// (`sender`, as [`Self::unwrap`] read it), when it is still a member of
    /// `group`: a commit was withheld from it.
    #[must_use]
    pub fn stale_member(&self, group: &DeviceGroup, label: &[u8; 32], sender: u32) -> Option<u32> {
        let past = self.past.as_ref().is_some_and(|k| k.matches(label));
        (past && group.is_member(sender) && sender != group.own_leaf()).then_some(sender)
    }

    /// Wraps one household MLS message for the feed, uploading it as a
    /// bundle first when it does not fit the envelope.
    pub async fn wrap<P: Poste + ?Sized>(&mut self, poste: &mut P, group: &DeviceGroup, provider: &Provider, mls: &[u8], now_ms: u64) -> Result<Parcel> {
        let keys = self.follow_epoch(group, provider)?.clone();
        Self::wrap_in(poste, keys, group, mls, now_ms).await
    }

    /// The label keys of `group`'s current epoch, for [`Self::wrap_in`].
    pub fn keys(&mut self, group: &DeviceGroup, provider: &Provider) -> Result<EpochKeys> {
        self.follow_epoch(group, provider).cloned()
    }

    /// Whether `label` is one of the current or the previous epoch.
    #[must_use]
    pub fn knows(&self, label: &[u8; 32]) -> bool {
        [&self.current, &self.past].into_iter().flatten().any(|k| k.matches(label))
    }

    /// Whether `keys` are those of the current or the previous epoch.
    #[must_use]
    pub fn holds(&self, keys: &EpochKeys) -> bool {
        [&self.current, &self.past].into_iter().flatten().any(|k| k == keys)
    }

    /// [`Self::wrap`] under `keys` (from [`Self::keys`]), for a caller
    /// whose provider is also its Poste.
    pub async fn wrap_in<P: Poste + ?Sized>(poste: &mut P, keys: EpochKeys, group: &DeviceGroup, mls: &[u8], now_ms: u64) -> Result<Parcel> {
        // The envelope payload is our leaf (4 bytes) and the `Carried`
        // (a tag byte, then the message or the bundle pointer).
        let carried = if mls.len() < ENVELOPE_PAYLOAD_MAX - LEAF_LEN {
            Carried::Inline(mls.to_vec())
        } else {
            let recipients = u32::try_from(group.leaves().len().saturating_sub(1).max(1)).map_err(|_| CoreError::Invalid)?;
            let audience = Audience { recipients, max_replicas: ReplicaCount::ONE, ttl_hours: BUNDLE_TTL_HOURS };
            let sealed = bundle::seal(BundleKind::Household, mls, audience, now_ms)?;
            bundle::upload(poste, &sealed).await?;
            sealed.carried(ReplicaIndex::new(0))?
        };
        let payload = [group.own_leaf().to_be_bytes().as_slice(), &carried.encode()].concat();
        Ok(Parcel { keys, payload })
    }

    /// Label keys to watch now (those of the current epoch). Returns only
    /// keys not returned before.
    pub fn watch(&mut self, group: &DeviceGroup, provider: &Provider) -> Result<Vec<EpochKeys>> {
        let keys = self.follow_epoch(group, provider)?.clone();
        if std::mem::replace(&mut self.watched, true) {
            return Ok(Vec::new());
        }
        Ok(vec![keys])
    }

    /// Unwraps a received parcel: the household MLS message and the leaf
    /// it names as its sender (the caller checks MLS names the same). A
    /// label of neither the current nor the previous epoch is refused. One
    /// of the previous epoch opens too; the group then refuses the message
    /// as older, and [`Self::stale_member`] tells who sent it.
    pub async fn unwrap<P: Poste + ?Sized>(&mut self, poste: &mut P, label: &[u8; 32], payload: &[u8], now_ms: u64) -> Result<(u32, Vec<u8>)> {
        if !self.knows(label) {
            return Err(CoreError::NotFound);
        }
        let (leaf, carried) = payload.split_first_chunk::<LEAF_LEN>().ok_or(CoreError::Invalid)?;
        let carried = Carried::decode(carried)?;
        let mls = bundle::receive(poste, &carried, BundleKind::Household, now_ms).await?.to_vec();
        Ok((u32::from_be_bytes(*leaf), mls))
    }
}

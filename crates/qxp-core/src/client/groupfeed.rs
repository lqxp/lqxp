//! The feed and the request plane for the group engine ([`crate::group`]):
//! the engine keeps the keys and says which epochs to watch; the client
//! verifies items against checkpoints as for any other label (nothing
//! reaches the engine before a verified checkpoint covers it) and makes
//! the deposits.

use qxp_wire::body::{Deposit, DepositAck, ErrorCode, DEPOSIT_LEN};
use qxp_wire::op;

use super::Client;
use crate::feed::VerifiedItem;
use crate::label::EpochKeys;
use crate::seams::OutgoingDeposit;
use crate::tokens::Context;
use crate::{kdf, CoreError, Result};

/// Group items held until the engine takes them.
pub const MAX_GROUP_ITEMS: usize = 4_096;

/// Own group deposits remembered until the feed brings them back; an
/// older one read back after that is refused and counted.
pub const MAX_OWN_GROUP_LABELS: usize = 1_024;

/// Times a group deposit is sent again after a transport error.
pub const GROUP_DEPOSIT_RESENDS: u32 = 2;

impl Client {
    /// Replaces the group epochs to watch ([`crate::group::GroupDevice::watched_keys`]).
    /// The feed connection sends the entries on its next update.
    pub fn watch_group_keys(&mut self, keys: &[EpochKeys]) {
        self.group_watch = keys.to_vec();
        self.entry_maps.clear();
    }

    /// Verified group items in feed order since the last call.
    pub fn take_group_items(&mut self) -> Vec<VerifiedItem> {
        self.group_items.drain(..).collect()
    }

    pub(super) fn queue_group_item(&mut self, item: VerifiedItem) {
        if self.group_items.len() >= MAX_GROUP_ITEMS {
            self.group_items.pop_front();
            self.drops.group_items_overflow += 1;
        }
        self.group_items.push_back(item);
    }

    /// Deposits one group envelope now and returns its feed position. The
    /// caller orders its own deposits: this one does not wait behind
    /// queued 1:1 deposits.
    pub async fn deposit_group(&mut self, deposit: &OutgoingDeposit) -> Result<u64> {
        let id: [u8; 16] = kdf::random()?;
        let generation_id: [u8; 32] = kdf::random()?;
        if self.own_group_labels.len() >= MAX_OWN_GROUP_LABELS {
            self.own_group_labels.pop_front();
        }
        self.own_group_labels.push_back(*deposit.label.as_bytes());
        let mut retried = false;
        let mut resends = 0;
        loop {
            let token = self.take_token(Context::Deposit).await?;
            let mut body = [0u8; DEPOSIT_LEN];
            Deposit { id: &id, label: deposit.label.as_bytes(), envelope: &deposit.envelope, token: &token, generation_id: &generation_id }
                .encode(&mut body)?;
            // A connection that dropped: the same deposit again, a bounded
            // number of times. The Poste answers one it already holds
            // (same id and digest) with the same acknowledgement, so
            // nothing is deposited twice.
            let answer = loop {
                match self.poste_call(op::DEPOSIT, &body).await {
                    Err(e) if resends < GROUP_DEPOSIT_RESENDS && super::messaging::is_transport(&e) => resends += 1,
                    other => break other,
                }
            };
            match answer {
                Ok(response) => {
                    if response.op != op::DEPOSIT_ACK {
                        return Err(CoreError::Invalid);
                    }
                    let ack = DepositAck::decode(&response.body)?;
                    if ack.id != id {
                        return Err(CoreError::Invalid);
                    }
                    return Ok(ack.seq);
                }
                // A token spent elsewhere or expired: one fresh token.
                Err(CoreError::Remote(code))
                    if !retried && (code == ErrorCode::DoubleSpend as u16 || code == ErrorCode::Expired as u16) =>
                {
                    retried = true;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

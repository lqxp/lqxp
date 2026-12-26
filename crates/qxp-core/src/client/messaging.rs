//! Conversations: invitations, sending, and processing of the verified feed.
//!
//! * Invitations: the inviter stores a KeyPackage
//!   in a write-once object whose keys derive from the link secret; the
//!   invitee creates the group, adds the KeyPackage, stores the Welcome as an
//!   object and deposits a reply under a slot label of keys derived from the
//!   secret.
//! * Messages: one MLS `PrivateMessage` per envelope, under a slot label of
//!   the current epoch (`crate::label`). Receivers watch one entry per
//!   conversation epoch and slot; the sender is authenticated by MLS, and
//!   its counter inside the plaintext shows a withheld message.
//! * Commits travel as objects referenced by an application message
//!   (`HANDSHAKE_OBJECT`); they take effect in the order the feed commits
//!   them: our own commit is merged when its pointer is seen in a verified
//!   checkpoint; a peer commit seen first wins and ours is dropped.
//! * Nothing is processed before a verified checkpoint covers it, and
//!   automatic network reactions wait a random delay.
//!
//! The work is split by concern: [`super::conversation`] (epochs, entries),
//! [`super::poste`] (request plane), [`super::deposit`], [`super::invite`],
//! [`super::direct`] (sending) and [`super::inbox`] (receiving); this module
//! keeps the limits, shared helpers and queries.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use qxp_wire::body::ErrorCode;

use super::state::Contact;
use super::Client;
use crate::envelope::ObjectRef;
use crate::proto::{self};
use crate::{CoreError, Result};

/// A replaced epoch stays watched until every peer wrote in a newer one,
/// MLS forgets it, or this long after it was replaced.
pub const OLD_EPOCH_TTL_MS: u64 = 24 * 3_600_000;
/// Skipped counters tracked at most for the withheld-message alarm.
pub const MAX_COUNTER_GAPS: usize = 1_024;
/// Entries one feed connection watches at most: one `WATCH` body.
pub const MAX_LIVE_ENTRIES: usize = qxp_wire::body::WATCH_MAX_ENTRIES;
/// Messages held at most while they wait for our commit to be ordered.
pub const MAX_HELD_MESSAGES: usize = 1_024;
/// Our self update is due after this many application messages of the
/// conversation, sent and received (a device that only receives heals
/// too), since our last update was merged; a copy of the state taken
/// meanwhile reads at most these plus the ones in flight.
pub const SELF_UPDATE_MESSAGES: u32 = 50;
/// Due after this long with at least one message since the last update.
pub const SELF_UPDATE_INTERVAL_MS: u64 = 24 * 3_600_000;
/// Due after this long even without a message.
pub const SELF_UPDATE_MAX_AGE_MS: u64 = 7 * 24 * 3_600_000;
/// A Poste request connection is replaced after this many operations or
/// this age, to limit what one connection links together.
pub const POSTE_MAX_USES: u32 = 20;
pub const POSTE_MAX_AGE_MS: u64 = 10 * 60_000;
/// A request connection idle this long is not reused: the Poste closes it
/// after 60 s, and a close that never reached us (a NAT that dropped the
/// mapping) would cost a request timeout.
pub const POSTE_MAX_IDLE_MS: u64 = 45_000;
/// Invitation objects: lifetime and reads.
pub const INVITE_TTL_HOURS: u16 = 168;
pub const INVITE_MAX_READS: u16 = 16;
pub const INVITE_LIFETIME_MS: u64 = 168 * 3_600_000;
/// Welcome and commit objects: the longest lifetime (7 days),
/// as long as the feed retains the pointer to them.
pub const OBJECT_TTL_HOURS: u16 = 168;
pub const WELCOME_MAX_READS: u16 = 4;
pub const COMMIT_MAX_READS: u16 = 16;
/// Deposits resent at most this many times when the feed omits them.
pub const MAX_RESENDS: u32 = 3;
/// Longest text message (UTF-8 bytes); the MLS message must fit one
/// envelope with its ML-DSA-44 signature.
pub const MAX_TEXT_BYTES: usize = crate::content::MAX_TEXT_BYTES;
/// Longest display name (characters).
pub const MAX_DISPLAY_NAME: usize = 64;
/// Items kept for a later attempt.
pub const MAX_RETRY_ITEMS: usize = 1024;

/// Transport failures (as opposed to an answer of the server).
pub(super) fn is_transport(e: &CoreError) -> bool {
    matches!(e, CoreError::Network(_) | CoreError::Timeout | CoreError::Noise)
}

/// Errors that leave an item to be retried later rather than dropped.
pub(super) fn is_transient(e: &CoreError) -> bool {
    match e {
        CoreError::Network(_) | CoreError::Timeout | CoreError::NoToken | CoreError::NotLoggedIn => true,
        CoreError::Remote(code) => {
            *code == ErrorCode::Unavailable as u16 || *code == ErrorCode::Quota as u16
        }
        _ => false,
    }
}

/// Names come from peers: bounded, without what [`super::profile::clean`]
/// removes; empty when nothing of it shows.
#[must_use]
pub fn sanitize_display_name(name: &str) -> String {
    let name = super::profile::clean(name, false).unwrap_or_default();
    name.chars().take(MAX_DISPLAY_NAME).collect::<String>().trim().to_owned()
}

pub(super) fn message_id(raw: &[u8; 16]) -> String {
    B64URL.encode(raw)
}

pub(crate) fn ref_to_msg(r: &ObjectRef) -> proto::ObjectRefMsg {
    proto::ObjectRefMsg {
        id: r.id.to_vec(),
        read_cap: r.read_cap.to_vec(),
        key: r.key.to_vec(),
        class: u32::from(r.class),
        digest: r.digest.to_vec(),
    }
}

pub(crate) fn msg_to_ref(m: &proto::ObjectRefMsg) -> Result<ObjectRef> {
    let arr = |v: &[u8]| -> Result<[u8; 32]> { v.try_into().map_err(|_| CoreError::Invalid) };
    Ok(ObjectRef {
        id: arr(&m.id)?,
        read_cap: arr(&m.read_cap)?,
        key: arr(&m.key)?,
        class: u8::try_from(m.class).map_err(|_| CoreError::Invalid)?,
        digest: arr(&m.digest)?,
    })
}

impl Client {
    // ---- queries ---------------------------------------------------------------

    /// Contacts.
    #[must_use]
    pub fn contacts(&self) -> Vec<Contact> {
        self.state.contacts.clone()
    }

    /// Number of deposits not yet seen in the verified feed.
    #[must_use]
    pub fn pending_deposits(&self) -> usize {
        self.state.pending.len()
    }
}

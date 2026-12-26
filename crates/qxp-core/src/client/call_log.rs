//! Call history: every call that rang
//! here or that we placed, with its direction, outcome and duration.
//!
//! The log lives only in the client state, which the platform stores
//! encrypted: it never leaves the device, not even to the household (each
//! device logs what it saw ring). Times and durations are this device's
//! clock, never what a peer claims. An entry follows the disappearing
//! timer its conversation had when the call ended, and goes
//! with its contact.

use serde::{Deserialize, Serialize};

use super::Client;
use crate::model::{CallDirection, CallEnd, CallId, CallMedia, ConversationId};
use crate::{kdf, CoreError, Result};

/// Entries kept; the oldest gives way. Bounds what a peer sending stale
/// invitations can make this device store.
pub const MAX_CALL_LOG: usize = 200;

/// One call of the history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct CallLogEntry {
    /// The call's handle, or a fresh one for an invitation that never
    /// rang; local only.
    pub id: CallId,
    pub conversation: ConversationId,
    pub direction: CallDirection,
    pub media: CallMedia,
    pub end: CallEnd,
    /// When it started ringing (or was placed) here.
    pub started_ms: u64,
    /// Someone answered: a member reached the call.
    pub answered: bool,
    /// From the answer to the end; 0 when never answered.
    pub duration_ms: u64,
    /// Rang here and nobody answered it, on any of our devices.
    pub missed: bool,
    /// Erased at this time (the conversation's disappearing timer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub expires_ms: Option<u64>,
}

/// Whether an ended call counts as missed: it rang here, nobody answered,
/// and it was not turned down or answered on another of our devices.
#[must_use]
pub const fn is_missed(direction: CallDirection, answered: bool, end: CallEnd) -> bool {
    matches!(direction, CallDirection::Incoming)
        && !answered
        && !matches!(end, CallEnd::Declined | CallEnd::AnsweredElsewhere | CallEnd::Unreachable | CallEnd::Refused { .. })
}

/// Appends `entry`, dropping the oldest beyond [`MAX_CALL_LOG`].
fn push_capped(log: &mut Vec<CallLogEntry>, entry: CallLogEntry) {
    log.push(entry);
    if log.len() > MAX_CALL_LOG {
        let extra = log.len() - MAX_CALL_LOG;
        log.drain(..extra);
    }
}

impl Client {
    /// Records an ended call (from `calls`); stamps its expiry.
    pub(super) fn log_call(&mut self, mut entry: CallLogEntry) {
        let now = self.now();
        entry.expires_ms = self.current_timer(entry.conversation).duration_ms().map(|d| now.saturating_add(d));
        push_capped(&mut self.state.ext.call_log, entry);
        self.dirty = true;
    }

    /// Records an invitation that could not ring any more.
    pub(super) fn log_missed(&mut self, conversation: ConversationId, media: CallMedia) {
        let Ok(bytes) = kdf::random() else { return };
        let now = self.now();
        self.log_call(CallLogEntry {
            id: CallId::from_bytes(bytes),
            conversation,
            direction: CallDirection::Incoming,
            media,
            end: CallEnd::Missed,
            started_ms: now,
            answered: false,
            duration_ms: 0,
            missed: true,
            expires_ms: None,
        });
    }

    /// The call history, newest first, without entries whose time has
    /// come. Read it again on `callState` (ended) and `callMissed`.
    #[must_use]
    pub fn call_log(&self) -> Vec<CallLogEntry> {
        let now = self.now();
        let mut log: Vec<CallLogEntry> = self.state.ext.call_log.iter().filter(|e| e.expires_ms.is_none_or(|t| t > now)).cloned().collect();
        log.sort_by_key(|e| core::cmp::Reverse(e.started_ms));
        log
    }

    /// Deletes one entry of the history. `NotFound` when it is not there.
    pub fn delete_call_log_entry(&mut self, id: &CallId) -> Result<()> {
        let before = self.state.ext.call_log.len();
        self.state.ext.call_log.retain(|e| e.id != *id);
        if self.state.ext.call_log.len() == before {
            return Err(CoreError::NotFound);
        }
        self.dirty = true;
        Ok(())
    }

    /// Deletes the whole history.
    pub fn clear_call_log(&mut self) {
        if !self.state.ext.call_log.is_empty() {
            self.state.ext.call_log.clear();
            self.dirty = true;
        }
    }

    /// Erases the entries whose time has come.
    pub(super) fn purge_call_log(&mut self, now: u64) {
        let before = self.state.ext.call_log.len();
        self.state.ext.call_log.retain(|e| e.expires_ms.is_none_or(|t| t > now));
        if self.state.ext.call_log.len() != before {
            self.dirty = true;
        }
    }

    /// Erases the entries of a removed contact.
    pub(super) fn forget_call_log(&mut self, conversation: ConversationId) {
        self.state.ext.call_log.retain(|e| e.conversation != conversation);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn entry(n: u8) -> CallLogEntry {
        CallLogEntry {
            id: CallId::from_bytes([n; 32]),
            conversation: ConversationId::from_bytes([1; ConversationId::LEN]),
            direction: CallDirection::Incoming,
            media: CallMedia { audio: true, video: false, screen: false },
            end: CallEnd::Missed,
            started_ms: u64::from(n),
            answered: false,
            duration_ms: 0,
            missed: true,
            expires_ms: None,
        }
    }

    #[test]
    fn a_flood_of_entries_keeps_only_the_newest() {
        let mut log = Vec::new();
        for n in 0..=u8::MAX {
            push_capped(&mut log, entry(n));
        }
        assert_eq!(log.len(), MAX_CALL_LOG);
        assert_eq!(log.first().unwrap().started_ms, 256 - MAX_CALL_LOG as u64);
        assert_eq!(log.last().unwrap().started_ms, 255);
    }

    #[test]
    fn only_an_unanswered_ring_that_nobody_turned_down_is_missed() {
        use CallDirection::{Incoming, Outgoing};
        assert!(is_missed(Incoming, false, CallEnd::Missed));
        assert!(is_missed(Incoming, false, CallEnd::Cancelled));
        assert!(!is_missed(Incoming, true, CallEnd::RemoteHungUp));
        assert!(!is_missed(Incoming, false, CallEnd::Declined));
        assert!(!is_missed(Incoming, false, CallEnd::AnsweredElsewhere));
        assert!(!is_missed(Outgoing, false, CallEnd::NoAnswer));
    }

    #[test]
    fn an_entry_reads_back_from_the_state_json() {
        let mut e = entry(3);
        e.expires_ms = Some(9);
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(serde_json::from_str::<CallLogEntry>(&json).unwrap(), e);
    }
}

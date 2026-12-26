//! What the log of a relay ([`FeedLog`]) says of the feed connections.
//!
//! [`FeedLog`]: super::hostile::FeedLog

#![allow(dead_code, clippy::unwrap_used)]

use std::collections::BTreeSet;

use qxp_wire::body::{Watch, WatchEntry};
use qxp_wire::op;

use super::hostile::{Channel, LoggedConnection};

/// Every entry a feed connection asked to watch in its lifetime.
pub fn watched(conn: &LoggedConnection) -> BTreeSet<WatchEntry> {
    conn.records
        .iter()
        .filter(|r| r.op == op::WATCH_SET || r.op == op::WATCH_ADD)
        .filter_map(|r| Watch::decode(&r.body).ok())
        .flat_map(|w| w.iter().collect::<Vec<_>>())
        .collect()
}

/// Slot fields (low 16 bits of the slot) of the entries a connection
/// watched: an entry prefix starts with its slot.
pub fn entry_slots(conn: &LoggedConnection) -> BTreeSet<u16> {
    watched(conn).iter().map(|e| u16::try_from(e.prefix() >> 48).unwrap()).collect()
}

/// Mode and slot field of the connection's `SUBSCRIBE`.
pub fn subscription(conn: &LoggedConnection) -> Option<(u8, u16)> {
    conn.records
        .iter()
        .find(|r| r.op == op::SUBSCRIBE)
        .map(|r| qxp_wire::body::Subscribe::decode(&r.body).unwrap())
        .map(|s| (s.mode, s.slot))
}

/// Live feed connections that watched an entry of another slot than
/// their own: each carries entries an earlier connection watched, which
/// links the two whatever the timing.
pub fn live_entries_of_other_slots(log: &[LoggedConnection]) -> Vec<(usize, u16, BTreeSet<u16>)> {
    log.iter()
        .filter(|c| c.channel == Channel::Feed)
        .filter_map(|c| match subscription(c) {
            Some((qxp_wire::body::SUBSCRIBE_LIVE, slot)) => {
                let slots = entry_slots(c);
                slots.iter().any(|s| *s != slot).then_some((c.id, slot, slots))
            }
            _ => None,
        })
        .collect()
}


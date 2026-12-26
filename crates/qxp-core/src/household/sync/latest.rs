//! Account state every device of the household keeps alike, as a list of
//! entries that each carry their own date: of two changes to one entry the
//! later stands, whatever the order they arrive in, and changes to
//! different entries never undo each other.
//!
//! ```text
//! message: 0x01 ‖ 0x26 ‖ extent u8 ‖ list
//! extent:  0 changes, 1 everything the device has, 2 send me yours (no entry)
//! list:    n u16 ‖ n × entry, ascending by (kind, key), none twice
//! entry:   kind u8 ‖ key length u8 ‖ key ‖ changed_ms u64 ‖ length u16 ‖ value
//! ```
//!
//! An entry of an unknown kind or key is kept and passed on. What an entry
//! holds never changes layout: another layout takes another key.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::Reader;
use crate::{CoreError, Result};

// The bounds of a list wherever it stands: a message, the state of a
// device, a transfer, a backup.
/// Most entries of a list.
pub const MAX_ENTRIES: usize = 8_192;
/// Longest key and value of an entry, in bytes.
pub const MAX_ENTRY_KEY: usize = 64;
pub const MAX_ENTRY_VALUE: usize = 4_096;
/// Longest list, in bytes.
pub const MAX_LIST_LEN: usize = 256 << 10;
/// Of which a device keeps this much of what it does not know.
pub const MAX_UNKNOWN_LEN: usize = 64 << 10;
/// An entry dated further ahead than this is not taken, and one this
/// device holds counts as the oldest: a clock that ran fast would win
/// until everyone had caught up with it. The only place of that rule.
pub(crate) const MAX_AHEAD_MS: u64 = 86_400_000;

/// A date as it counts at `now_ms`; `None` when it is too far ahead.
fn counted(changed_ms: u64, now_ms: u64) -> Option<u64> {
    (changed_ms <= now_ms.saturating_add(MAX_AHEAD_MS)).then_some(changed_ms)
}

/// When to ask again for an entry refused for its date: once the date can be
/// taken, and within a day, for the other clock may be right by then.
fn again_at(changed_ms: u64, now_ms: u64) -> u64 {
    changed_ms.min(now_ms.saturating_add(2 * MAX_AHEAD_MS)).saturating_sub(MAX_AHEAD_MS)
}

/// Whether the time of [`again_at`] came, or lies where only a clock set
/// back since can have put it.
#[must_use]
pub fn again_due(again_ms: u64, now_ms: u64) -> bool {
    again_ms <= now_ms || counted(again_ms, now_ms).is_none()
}

pub const KIND_SETTING: u8 = 1;
pub const KIND_CHAT: u8 = 2;
/// Its key is the SHA-256 of the contact's key.
pub const KIND_BLOCKED: u8 = 3;
pub const KIND_PROFILE: u8 = 4;
/// The last check of a contact's safety number. Its key is the SHA-256 of
/// the key that was compared, so no result outlives a key change; its value
/// is [`CHECK_MATCHED`] or [`CHECK_FAILED`], the larger one.
pub const KIND_CHECK: u8 = 5;
pub const CHECK_MATCHED: &[u8] = &[0];
pub const CHECK_FAILED: &[u8] = &[1];

/// What a message with entries is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Extent {
    /// What the device changed.
    Changes = 0,
    /// All the device has, so that a new one knows it lacks nothing.
    Everything = 1,
    /// Asks the others for everything; no entry.
    Ask = 2,
}

/// What a full list gives up first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Worth {
    Unknown,
    Chat,
    /// Below what protects: a device that floods the list with settings
    /// must not leave a block without room.
    Setting,
    /// Blocked contacts, checks, the profile and who gets the name only:
    /// never given up, for losing one can lower a protection.
    Kept,
}

/// The value may hold the key of an object: never printed, wiped.
#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub kind: u8,
    pub key: Vec<u8>,
    pub changed_ms: u64,
    pub value: Vec<u8>,
    /// Owed to the other devices; local, not part of the list.
    #[serde(default)]
    pub unsent: bool,
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        (self.id(), self.changed_ms, &self.value) == (other.id(), other.changed_ms, &other.value)
    }
}

impl Eq for Entry {}

impl core::fmt::Debug for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Entry").field("kind", &self.kind).field("changed_ms", &self.changed_ms).finish_non_exhaustive()
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl Entry {
    fn id(&self) -> (u8, &[u8]) {
        (self.kind, &self.key)
    }

    /// What decides between two versions of one entry: the date, then the
    /// larger value. A value that protects more must therefore be the
    /// larger one.
    fn rank(&self, now_ms: u64) -> (u64, &[u8]) {
        (self.counts_at(now_ms).unwrap_or(0), &self.value)
    }

    /// Its date as it counts at `now_ms`; `None` when it is too far ahead.
    /// One that protects always counts, cut to the furthest date taken: a
    /// wrong clock must not undo it.
    fn counts_at(&self, now_ms: u64) -> Option<u64> {
        if self.protects() { Some(self.changed_ms.min(now_ms.saturating_add(MAX_AHEAD_MS))) } else { counted(self.changed_ms, now_ms) }
    }

    /// A failed check, a blocked contact (kind 3: 1 no, 2 yes) or one that
    /// gets the name only. A value this version does not know protects.
    #[must_use]
    pub fn protects(&self) -> bool {
        self.worth() == Worth::Kept
            && match (self.kind, &self.key[..]) {
                (KIND_CHECK, _) => self.value != CHECK_MATCHED,
                (KIND_BLOCKED, _) => self.value != [1],
                (KIND_PROFILE, [9, ..]) => self.value != [0],
                _ => false,
            }
    }

    fn encoded_len(&self) -> usize {
        12 + self.key.len() + self.value.len()
    }

    fn fits(&self) -> bool {
        self.key.len() <= MAX_ENTRY_KEY && self.value.len() <= MAX_ENTRY_VALUE
    }

    fn worth(&self) -> Worth {
        match (self.kind, &self.key[..]) {
            (KIND_PROFILE, [1..=8 | 10]) => Worth::Kept,
            (KIND_BLOCKED | KIND_CHECK, key) if key.len() == 32 => Worth::Kept,
            (KIND_PROFILE, [9, contact @ ..]) if contact.len() == 32 => Worth::Kept,
            // The form of every setting: a row of 4 capitals or digits, a u32.
            (KIND_SETTING, row) if row.len() == 4 && self.value.len() == 4 && row.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) => Worth::Setting,
            (KIND_CHAT, _) => Worth::Chat,
            _ => Worth::Unknown,
        }
    }
}

/// The entries of this device, ascending by kind and key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Vec<Entry>")]
pub struct Latest(Vec<Entry>);

/// Put in order, the later of two entries kept: the search of a list out of
/// order would not find what it holds.
impl From<Vec<Entry>> for Latest {
    fn from(mut entries: Vec<Entry>) -> Self {
        entries.sort_by(|a, b| (a.id(), a.changed_ms, &a.value).cmp(&(b.id(), b.changed_ms, &b.value)));
        entries.dedup_by(|later, kept| {
            let twice = later.id() == kept.id();
            if twice {
                std::mem::swap(later, kept);
            }
            twice
        });
        Self(entries)
    }
}

impl Latest {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.0
    }

    fn find(&self, kind: u8, key: &[u8]) -> std::result::Result<usize, usize> {
        self.0.binary_search_by(|e| e.id().cmp(&(kind, key)))
    }

    #[must_use]
    pub fn get(&self, kind: u8, key: &[u8]) -> Option<&Entry> {
        self.find(kind, key).ok().map(|i| &self.0[i])
    }

    /// Puts `entry` in its place, in that of an earlier one if there is one.
    /// A full list gives up the oldest entries of less worth; `false`, with
    /// nothing changed, when that is not enough.
    // reads the whole list each time, 8 192 short entries at most.
    fn place(&mut self, entry: Entry) -> bool {
        let worth = entry.worth();
        let (mut len, mut unknown, mut count) = (2 + entry.encoded_len(), 0, 1);
        let mut less: Vec<(Worth, u64, usize)> = Vec::new();
        for (i, e) in self.0.iter().enumerate().filter(|(_, e)| e.id() != entry.id()) {
            (len, count) = (len + e.encoded_len(), count + 1);
            unknown += if e.worth() == Worth::Unknown { e.encoded_len() } else { 0 };
            if e.worth() < worth {
                less.push((e.worth(), e.changed_ms, i));
            }
        }
        if !entry.fits() || (worth == Worth::Unknown && unknown + entry.encoded_len() > MAX_UNKNOWN_LEN) {
            return false;
        }
        less.sort_unstable();
        let mut given_up = Vec::new();
        for (_, _, i) in less {
            if len <= MAX_LIST_LEN && count <= MAX_ENTRIES {
                break;
            }
            (len, count) = (len - self.0[i].encoded_len(), count - 1);
            given_up.push(i);
        }
        if len > MAX_LIST_LEN || count > MAX_ENTRIES {
            return false;
        }
        given_up.sort_unstable();
        for i in given_up.into_iter().rev() {
            self.0.remove(i);
        }
        match self.find(entry.kind, &entry.key) {
            Ok(i) => self.0[i] = entry,
            Err(i) => self.0.insert(i, entry),
        }
        true
    }

    /// A change made on this device: dated after the one it replaces.
    /// `TooLarge` past a bound, with nothing changed.
    pub fn set(&mut self, kind: u8, key: &[u8], value: Vec<u8>, now_ms: u64) -> Result<()> {
        let mut new = Entry { kind, key: key.to_vec(), changed_ms: now_ms, value, unsent: true };
        if let Some(old) = self.get(kind, key) {
            // One that protects goes after any date: that date may be right
            // and this clock slow.
            let old_ms = if new.protects() { old.changed_ms } else { old.counts_at(now_ms).unwrap_or(0) };
            new.changed_ms = now_ms.max(old_ms.saturating_add(1));
        }
        if !self.place(new) {
            return Err(CoreError::TooLarge);
        }
        Ok(())
    }

    /// Another value for the same change: its date stays, so a change made
    /// elsewhere since still wins. The other devices take it when its bytes
    /// are the larger ones.
    pub fn renew(&mut self, kind: u8, key: &[u8], value: Vec<u8>) {
        match self.get(kind, key).map(|e| e.changed_ms) {
            // Without room the earlier value stays.
            Some(changed_ms) => _ = self.place(Entry { kind, key: key.to_vec(), changed_ms, value, unsent: true }),
            None => self.seed(kind, key, value),
        }
    }

    /// What this device had before entries were dated: any dated change
    /// wins over it.
    pub fn seed(&mut self, kind: u8, key: &[u8], value: Vec<u8>) {
        if self.find(kind, key).is_err() {
            // A list without room keeps what it has.
            let _ = self.set(kind, key, value, 0);
        }
    }

    pub fn remove(&mut self, kind: u8, key: &[u8]) {
        if let Ok(i) = self.find(kind, key) {
            self.0.remove(i);
        }
    }

    /// The entries owed to the other devices, or all of them. One they would
    /// refuse is dated now: the clock was set right since. A smaller lead
    /// stays, for it may be what puts the change after the one it replaced.
    pub fn owed(&mut self, extent: Extent, now_ms: u64) -> Vec<Entry> {
        let leaves = |e: &&mut Entry| e.unsent || extent == Extent::Everything;
        self.0
            .iter_mut()
            .filter(leaves)
            .map(|e| {
                // One that protects leaves as it is: the others cut it.
                if !e.protects() {
                    e.changed_ms = counted(e.changed_ms, now_ms).unwrap_or(now_ms);
                }
                e.clone()
            })
            .collect()
    }

    #[must_use]
    pub fn owes(&self) -> bool {
        self.0.iter().any(|e| e.unsent)
    }

    /// Every entry is owed to the other devices.
    pub fn owe_all(&mut self) {
        self.0.iter_mut().for_each(|e| e.unsent = true);
    }

    /// `entries`, ascending, left; one changed again since is still owed.
    pub fn sent(&mut self, entries: &[Entry]) {
        for e in &mut self.0 {
            e.unsent &= entries.binary_search_by(|s| s.id().cmp(&e.id())).map_or(true, |i| entries[i] != *e);
        }
    }

    /// Takes from another device's list what is later than ours. Returns the
    /// entries whose value is another one now, and when to ask for the list
    /// again if an entry was refused for its date, or one never given up
    /// found no room: without that the devices could differ for ever. Ours is owed where it is the later one; a
    /// refused entry is not answered, for two devices whose clocks disagree
    /// would answer each other for ever.
    pub fn merge(&mut self, theirs: Vec<Entry>, now_ms: u64) -> (Vec<Entry>, Option<u64>) {
        let (mut changed, mut again) = (Vec::new(), None);
        for mut e in theirs {
            let mut ask = |at: u64| again = Some(again.map_or(at, |a: u64| a.min(at)));
            let Some(changed_ms) = e.counts_at(now_ms) else {
                ask(again_at(e.changed_ms, now_ms));
                continue;
            };
            (e.changed_ms, e.unsent) = (changed_ms, false);
            let mut news = true;
            if let Ok(i) = self.find(e.kind, &e.key) {
                let ours = &mut self.0[i];
                match e.rank(now_ms).cmp(&ours.rank(now_ms)) {
                    Ordering::Less => {
                        ours.unsent = true;
                        continue;
                    }
                    Ordering::Equal => continue,
                    Ordering::Greater => news = e.value != ours.value,
                }
            }
            if !self.place(e.clone()) {
                if e.worth() == Worth::Kept {
                    ask(now_ms.saturating_add(MAX_AHEAD_MS));
                }
            } else if news {
                changed.push(e);
            }
        }
        (changed, again)
    }
}

/// `entries` must be ascending, as [`Latest`] keeps them.
pub fn encode(entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(2 + entries.iter().map(Entry::encoded_len).sum::<usize>()));
    if entries.len() > MAX_ENTRIES || out.capacity() > MAX_LIST_LEN || !entries.iter().all(Entry::fits) {
        return Err(CoreError::TooLarge);
    }
    out.extend_from_slice(&u16::try_from(entries.len()).map_err(|_| CoreError::TooLarge)?.to_be_bytes());
    for e in entries {
        out.push(e.kind);
        out.push(u8::try_from(e.key.len()).map_err(|_| CoreError::TooLarge)?);
        out.extend_from_slice(&e.key);
        out.extend_from_slice(&e.changed_ms.to_be_bytes());
        out.extend_from_slice(&u16::try_from(e.value.len()).map_err(|_| CoreError::TooLarge)?.to_be_bytes());
        out.extend_from_slice(&e.value);
    }
    Ok(out)
}

/// Strict: within the bounds, strictly ascending, nothing left over.
pub fn decode(bytes: &[u8]) -> Result<Vec<Entry>> {
    if bytes.len() > MAX_LIST_LEN {
        return Err(CoreError::TooLarge);
    }
    let mut r = Reader { rest: bytes };
    let be16 = |b: &[u8]| usize::from(b[0]) << 8 | usize::from(b[1]);
    let n = be16(r.take(2)?);
    if n > MAX_ENTRIES {
        return Err(CoreError::TooLarge);
    }
    let mut entries: Vec<Entry> = Vec::new();
    for _ in 0..n {
        let head = r.take(2)?;
        let key = r.take(usize::from(head[1]))?.to_vec();
        let changed_ms = u64::from_be_bytes(r.take(8)?.try_into().map_err(|_| CoreError::Invalid)?);
        let len = be16(r.take(2)?);
        let entry = Entry { kind: head[0], key, changed_ms, value: r.take(len)?.to_vec(), unsent: false };
        if !entry.fits() {
            return Err(CoreError::TooLarge);
        }
        if entries.last().is_some_and(|last| last.id() >= entry.id()) {
            return Err(CoreError::Invalid);
        }
        entries.push(entry);
    }
    if !r.rest.is_empty() {
        return Err(CoreError::Invalid);
    }
    Ok(entries)
}

/// An encoded list inside a backup or a transfer, empty when there is
/// none: never printed, wiped.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LatestList(Vec<u8>);

impl LatestList {
    pub fn new(entries: &[Entry]) -> Result<Self> {
        if entries.is_empty() {
            return Ok(Self::default());
        }
        Ok(Self(encode(entries)?.to_vec()))
    }

    /// The entries. One bad list must not cost a whole restore: the caller
    /// goes on without it, and says so.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        if self.0.is_empty() { Ok(Vec::new()) } else { decode(&self.0) }
    }
}

impl core::fmt::Debug for LatestList {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LatestList").field("len", &self.0.len()).finish_non_exhaustive()
    }
}

impl Drop for LatestList {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    fn entry(kind: u8, key: &[u8], changed_ms: u64, value: &[u8]) -> Entry {
        Entry { kind, key: key.to_vec(), changed_ms, value: value.to_vec(), unsent: false }
    }

    fn take(l: &mut Latest, from: &Latest, now: u64) -> Vec<Entry> {
        l.merge(decode(&encode(from.entries()).unwrap()).unwrap(), now).0
    }

    #[test]
    fn a_list_has_one_encoding_and_bounds() {
        let list = [entry(1, b"", 5, b"a"), entry(4, &[1], 6, b""), entry(4, &[9, 7], 7, &[0; MAX_ENTRY_VALUE]), entry(200, &[1; MAX_ENTRY_KEY], u64::MAX, b"later")];
        let bytes = encode(&list).unwrap();
        assert_eq!(decode(&bytes).unwrap(), list);
        assert_eq!(&encode(&list[..1]).unwrap()[..], [0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 1, b'a']);
        assert_eq!(decode(&[0, 0]).unwrap(), []);
        for cut in 0..200 {
            assert!(decode(&bytes[..cut]).is_err(), "{cut}");
        }
        assert!(decode(&[&bytes[..], &[0]].concat()).is_err(), "a byte left over");
        let raw = |list: &[Entry]| encode(list).unwrap();
        assert_eq!(decode(&raw(&[list[1].clone(), list[0].clone()])).unwrap_err(), CoreError::Invalid, "not in order");
        assert_eq!(decode(&raw(&[list[1].clone(), list[1].clone()])).unwrap_err(), CoreError::Invalid, "twice");
        // Over each bound, on both sides.
        assert_eq!(encode(&[entry(1, &[0; MAX_ENTRY_KEY + 1], 0, b"")]).unwrap_err(), CoreError::TooLarge);
        assert_eq!(encode(&[entry(1, b"", 0, &[0; MAX_ENTRY_VALUE + 1])]).unwrap_err(), CoreError::TooLarge);
        let long_key = [&[0, 1, 1, 65][..], &[0; 65], &[0; 10]].concat();
        assert_eq!(decode(&long_key).unwrap_err(), CoreError::TooLarge);
        let long_value = [&[0, 1, 1, 0][..], &[0; 8], &[0x10, 1], &[0; 4_097]].concat();
        assert_eq!(decode(&long_value).unwrap_err(), CoreError::TooLarge);
        let many: Vec<Entry> = (0..=MAX_ENTRIES as u32).map(|i| entry(1, &i.to_be_bytes(), 0, b"")).collect();
        assert_eq!(encode(&many).unwrap_err(), CoreError::TooLarge);
        assert!(encode(&many[1..]).is_ok());
        assert_eq!(decode(&[0x20, 1]).unwrap_err(), CoreError::TooLarge);
        assert_eq!(decode(&vec![0; MAX_LIST_LEN + 1]).unwrap_err(), CoreError::TooLarge);
        let heavy: Vec<Entry> = (0..64u32).map(|i| entry(1, &i.to_be_bytes(), 0, &[0; MAX_ENTRY_VALUE])).collect();
        assert_eq!(encode(&heavy).unwrap_err(), CoreError::TooLarge);
    }

    fn listed_len(l: &Latest) -> usize {
        encode(l.entries()).unwrap().len()
    }

    #[test]
    fn a_stored_list_out_of_order_still_finds_what_it_holds() {
        let stored = [entry(5, &[9], 7, &[1]), entry(4, &[1], 1, b"a"), entry(5, &[9], 6, &[0]), entry(5, &[2], 1, &[0])];
        let l: Latest = serde_json::from_value(serde_json::to_value(stored).unwrap()).unwrap();
        assert_eq!(l.get(5, &[9]).map(|e| e.value.clone()), Some(vec![1]), "the later of the two");
        assert_eq!((l.entries().len(), decode(&encode(l.entries()).unwrap()).unwrap() == l.entries()), (3, true));
        assert_eq!(serde_json::from_value::<Latest>(serde_json::to_value(&l).unwrap()).unwrap(), l);
    }

    #[test]
    fn a_full_list_takes_no_more_and_keeps_what_it_has() {
        let mut l = Latest::default();
        let mut n = 0u32;
        while l.set(KIND_CHAT, &n.to_be_bytes(), vec![0; 1_000], NOW).is_ok() {
            n += 1;
        }
        assert!(listed_len(&l) <= MAX_LIST_LEN && listed_len(&l) > MAX_LIST_LEN - 1_016);
        let before = l.clone();
        assert!(l.merge(vec![entry(KIND_CHAT, b"new", NOW, &[1; 1_000])], NOW).0.is_empty());
        // A longer value in the place of a short one is held to the bound too.
        assert_eq!(l.set(KIND_CHAT, &0u32.to_be_bytes(), vec![0; MAX_ENTRY_VALUE], NOW), Err(CoreError::TooLarge));
        assert!(l.merge(vec![entry(KIND_CHAT, &0u32.to_be_bytes(), NOW + 1, &[0; MAX_ENTRY_VALUE])], NOW).0.is_empty());
        l.renew(KIND_CHAT, &0u32.to_be_bytes(), vec![0; MAX_ENTRY_VALUE]);
        assert_eq!(l, before);
    }

    #[test]
    fn a_full_list_still_takes_a_protection() {
        let blocked = |l: &Latest, i: u8| l.get(KIND_BLOCKED, &[i; 32]).is_some();
        let sharing = [&[9][..], &[7; 32]].concat();
        // Full by its bytes, then by its entries.
        for value in [1_000, 0] {
            let mut l = Latest::default();
            let mut n = 0u32;
            while l.set(200, &n.to_be_bytes(), vec![0; value], NOW - 9 + u64::from(n % 3)).is_ok() {
                n += 1;
            }
            // Chats up to the bound: one more would already push an unknown one out.
            while l.entries().len() < MAX_ENTRIES && listed_len(&l) + 16 + value <= MAX_LIST_LEN {
                l.set(KIND_CHAT, &n.to_be_bytes(), vec![0; value], NOW - 5 + u64::from(n % 3)).unwrap();
                n += 1;
            }
            let kinds = |l: &Latest, kind: u8| l.entries().iter().filter(|e| e.kind == kind).count();
            let (unknown, chats) = (kinds(&l, 200), kinds(&l, KIND_CHAT));
            assert!(unknown > 0 && chats > 0);
            l.set(KIND_BLOCKED, &[1; 32], vec![1], NOW).unwrap();
            assert_eq!(l.merge(vec![entry(KIND_BLOCKED, &[2; 32], NOW, &[1])], NOW).0.len(), 1);
            l.set(KIND_PROFILE, &sharing, vec![1], NOW).unwrap();
            l.set(KIND_CHECK, &[4; 32], CHECK_FAILED.to_vec(), NOW).unwrap();
            assert!(blocked(&l, 1) && blocked(&l, 2) && l.get(KIND_PROFILE, &sharing).is_some());
            assert!(kinds(&l, 200) < unknown && kinds(&l, KIND_CHAT) == chats, "what is not known goes first");
            assert!(l.entries().len() <= MAX_ENTRIES && listed_len(&l) <= MAX_LIST_LEN);
            // Nothing unknown left: the chats give way, the protections never.
            for i in 0..2_000u32 {
                l.set(KIND_BLOCKED, &[&[3; 28][..], &i.to_be_bytes()].concat(), vec![1], NOW).unwrap();
            }
            assert!(blocked(&l, 1) && blocked(&l, 2) && listed_len(&l) <= MAX_LIST_LEN);
            assert!(l.get(KIND_CHECK, &[4; 32]).is_some());
        }
    }

    /// H3: settings, whatever a device puts in them, never leave a block
    /// without room.
    #[test]
    fn settings_leave_room_for_what_protects() {
        let mut l = Latest::default();
        let long = (0..64u32).take_while(|i| l.set(KIND_SETTING, &i.to_be_bytes(), vec![0; MAX_ENTRY_VALUE], NOW).is_ok()).count();
        assert_eq!(long, 15, "no row: a quarter of the list, like all that is not known");
        let row = |i: u32| format!("{:04}", i).into_bytes();
        for i in 0..MAX_ENTRIES as u32 {
            l.set(KIND_SETTING, &row(i), vec![0; 4], NOW).unwrap();
        }
        assert_eq!(l.entries().len(), MAX_ENTRIES);
        l.set(KIND_BLOCKED, &[1; 32], vec![2], NOW).unwrap();
        assert_eq!(l.merge(vec![entry(KIND_PROFILE, &[&[9][..], &[2; 32]].concat(), NOW, &[1])], NOW).0.len(), 1);
        assert_eq!(l.set(KIND_CHAT, b"chat", vec![0; 4], NOW), Err(CoreError::TooLarge), "settings stay before chats");
    }

    #[test]
    fn what_is_never_given_up_and_finds_no_room_is_asked_for_again() {
        let mut l = Latest::default();
        let key = |i: u32| [&[3; 28][..], &i.to_be_bytes()].concat();
        let full = (0..).take_while(|i| l.set(KIND_BLOCKED, &key(*i), vec![2], NOW).is_ok()).count();
        assert!(full > 5_000);
        let before = l.clone();
        assert_eq!(l.merge(vec![entry(KIND_BLOCKED, &[9; 32], NOW, &[2])], NOW), (Vec::new(), Some(NOW + MAX_AHEAD_MS)));
        assert_eq!(l.merge(vec![entry(KIND_CHAT, &[5; 40], NOW, &[2])], NOW), (Vec::new(), None));
        assert_eq!(l, before);
    }

    /// H2: a protection is never refused, nor dated before the choice it
    /// replaces, however wrong the clocks are.
    #[test]
    fn a_wrong_clock_does_not_undo_a_protection() {
        const YEAR: u64 = 365 * MAX_AHEAD_MS;
        let sharing = [&[9][..], &[7; 32]].concat();
        for (kind, key, loose, strict) in [(KIND_PROFILE, &sharing[..], 0, 1), (KIND_BLOCKED, &[7; 32][..], 1, 2), (KIND_CHECK, &[7; 32], 0, 1)] {
            // Chosen on a device whose clock is a year behind.
            let (mut slow, mut other) = (Latest::default(), Latest::default());
            slow.set(kind, key, vec![loose], NOW).unwrap();
            take(&mut other, &slow, NOW);
            slow.set(kind, key, vec![strict], NOW - YEAR).unwrap();
            let sent = slow.owed(Extent::Everything, NOW - YEAR);
            other.merge(sent, NOW);
            assert_eq!(other.get(kind, key).unwrap().value, [strict], "kind {kind}, slow");
            // A year ahead, the protection is taken with a date cut, the
            // other choice is not.
            let mut other = Latest::default();
            assert!(other.merge(vec![entry(kind, key, NOW + YEAR, &[loose])], NOW).0.is_empty());
            assert_eq!(other.merge(vec![entry(kind, key, NOW + YEAR, &[strict])], NOW).0.len(), 1);
            assert_eq!(other.get(kind, key).unwrap().changed_ms, NOW + MAX_AHEAD_MS, "kind {kind}, fast");
            // The user can still undo it.
            other.set(kind, key, vec![loose], NOW + 5).unwrap();
            assert_eq!(other.get(kind, key).unwrap().value, [loose]);
        }
    }

    #[test]
    fn what_is_not_known_takes_a_quarter_at_most() {
        let mut l = Latest::default();
        let flood: Vec<Entry> = (0..500u32).map(|i| entry(200, &i.to_be_bytes(), NOW, &[0; 1_000])).collect();
        l.merge(flood, NOW);
        assert!(listed_len(&l) <= MAX_UNKNOWN_LEN + 2 && l.entries().len() > 60);
        l.set(KIND_CHAT, b"chat", vec![0; MAX_ENTRY_VALUE], NOW).unwrap();
        // Neither a longer key nor another one passes for what is never given up.
        for (kind, key) in [(KIND_PROFILE, vec![11]), (KIND_PROFILE, vec![9, 1]), (KIND_PROFILE, vec![1, 1]), (KIND_BLOCKED, vec![1; 31])] {
            assert_eq!(l.set(kind, &key, vec![0; 1_000], NOW), Err(CoreError::TooLarge), "{kind} {key:?}");
        }
    }

    #[test]
    fn two_devices_offline_lose_neither_change() {
        let (mut a, mut b) = (Latest::default(), Latest::default());
        for l in [&mut a, &mut b] {
            l.set(4, &[1], b"old name".to_vec(), NOW).unwrap();
            l.set(4, &[3], b"old status".to_vec(), NOW).unwrap();
            // Both told the other of these long ago.
            l.sent(&l.clone().owed(Extent::Changes, NOW));
        }
        a.set(4, &[1], b"new name".to_vec(), NOW + 10).unwrap();
        b.set(4, &[3], b"new status".to_vec(), NOW + 5).unwrap();
        // Each sends what it changed, once.
        let (from_a, from_b) = (a.owed(Extent::Changes, NOW + 20), b.owed(Extent::Changes, NOW + 20));
        a.sent(&from_a);
        b.sent(&from_b);
        assert!(!a.owes() && !b.owes());
        assert_eq!(a.merge(from_b, NOW + 20).0.len(), 1);
        assert_eq!(b.merge(from_a, NOW + 20).0.len(), 1);
        assert_eq!(a, b);
        assert_eq!((&a.get(4, &[1]).unwrap().value[..], &a.get(4, &[3]).unwrap().value[..]), (&b"new name"[..], &b"new status"[..]));
        assert!(take(&mut a, &b, NOW + 20).is_empty() && !a.owes(), "the exchange ends");
    }

    #[test]
    fn a_change_waits_until_it_left_and_an_older_list_is_answered() {
        let mut l = Latest::default();
        l.set(4, &[1], b"a".to_vec(), NOW).unwrap();
        let leaving = l.owed(Extent::Changes, NOW);
        l.set(4, &[1], b"b".to_vec(), NOW).unwrap();
        l.sent(&leaving);
        assert!(l.owes(), "changed again while the first one left");
        l.sent(&l.clone().owed(Extent::Changes, NOW + 1));
        assert!(!l.owes());
        assert!(l.merge(leaving, NOW).0.is_empty());
        assert!(l.owes(), "the other device has an older one");
        // A date the others would refuse is brought back before it leaves.
        l.set(4, &[2], b"c".to_vec(), u64::MAX).unwrap();
        l.set(4, &[3], b"d".to_vec(), NOW + 5_000).unwrap();
        let dates: Vec<u64> = l.owed(Extent::Changes, NOW + 10).iter().map(|e| e.changed_ms).collect();
        assert_eq!(dates[1..], [NOW + 10, NOW + 5_000]);
    }

    #[test]
    fn the_order_of_arrival_does_not_matter_and_a_tie_is_settled_alike() {
        let lists: Vec<Latest> = [(NOW, &b"a"[..]), (NOW, b"b"), (NOW - 1, b"z")]
            .into_iter()
            .map(|(at, value)| {
                let mut l = Latest::default();
                l.set(4, &[2], value.to_vec(), at).unwrap();
                l
            })
            .collect();
        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2], [1, 2, 0], [0, 2, 1], [2, 0, 1]] {
            let mut l = Latest::default();
            for i in order {
                take(&mut l, &lists[i], NOW);
            }
            assert_eq!(l, lists[1], "{order:?}");
        }
    }

    #[test]
    fn a_change_is_always_dated_after_the_one_it_replaces() {
        let mut l = Latest::default();
        l.set(4, &[1], b"first".to_vec(), NOW).unwrap();
        // The clock went back a day.
        l.set(4, &[1], b"second".to_vec(), NOW - MAX_AHEAD_MS).unwrap();
        assert_eq!(l.get(4, &[1]).unwrap().changed_ms, NOW + 1);
        // Further back, the first date counts as the oldest for everyone:
        // the present one wins over it.
        l.set(4, &[1], b"third".to_vec(), NOW - 31_536_000_000).unwrap();
        assert_eq!(l.get(4, &[1]).unwrap().changed_ms, NOW - 31_536_000_000);
    }

    #[test]
    fn a_clock_far_ahead_does_not_win_for_ever() {
        let dated = |at: u64, value: &[u8]| {
            let mut l = Latest::default();
            l.set(4, &[1], value.to_vec(), at).unwrap();
            l
        };
        // A day ahead is taken, a moment more is not, nor answered.
        assert_eq!(take(&mut dated(NOW, b"a"), &dated(NOW + MAX_AHEAD_MS, b"b"), NOW).len(), 1);
        for ahead in [NOW + MAX_AHEAD_MS + 1, u64::MAX] {
            let mut right = dated(NOW, b"a");
            right.sent(&right.clone().owed(Extent::Changes, NOW));
            assert!(take(&mut right, &dated(ahead, b"b"), NOW).is_empty() && !right.owes());
            assert_eq!(right, dated(NOW, b"a"));
            assert!(take(&mut Latest::default(), &dated(ahead, b"b"), NOW).is_empty());
        }
        // Its clock set right, the device takes an older change of another
        // one and dates its own by the right time again.
        let mut fast = dated(u64::MAX, b"from 2099");
        assert_eq!(take(&mut fast, &dated(NOW - 5, b"a"), NOW).len(), 1);
        let mut fast = dated(u64::MAX, b"from 2099");
        fast.set(4, &[1], b"now".to_vec(), NOW).unwrap();
        assert_eq!(fast, dated(NOW, b"now"));
    }

    #[test]
    fn a_date_put_ahead_on_purpose_loses_to_the_next_change() {
        // A stolen device writes the loose setting a day ahead; the owner
        // taps the strict one ten minutes later, on another device.
        let mut thief = Latest::default();
        thief.set(KIND_SETTING, b"profile", vec![0], NOW + MAX_AHEAD_MS).unwrap();
        let (mut phone, mut laptop) = (Latest::default(), Latest::default());
        take(&mut phone, &thief, NOW);
        take(&mut laptop, &thief, NOW);
        let later = NOW + 600_000;
        phone.set(KIND_SETTING, b"profile", vec![1], later).unwrap();
        let owed = phone.owed(Extent::Changes, later);
        assert_eq!(laptop.merge(owed, later).0.len(), 1);
        assert_eq!(laptop.get(KIND_SETTING, b"profile").unwrap().value, [1]);
    }

    #[test]
    fn an_entry_refused_for_its_date_comes_back() {
        const DAY: u64 = MAX_AHEAD_MS;
        // The clock that wrote it was wrong: once right, everything it sends
        // carries a date the others take.
        let mut fast = Latest::default();
        fast.set(4, &[1], b"new".to_vec(), NOW + 9 * DAY).unwrap();
        let sent = fast.owed(Extent::Changes, NOW + 9 * DAY);
        fast.sent(&sent);
        let mut other = Latest::default();
        other.set(4, &[1], b"old".to_vec(), NOW - 1).unwrap();
        let (changed, again) = other.merge(sent.clone(), NOW);
        assert!(changed.is_empty());
        assert_eq!(again, Some(NOW + DAY), "asked for within a day");
        assert!(!again_due(NOW + DAY, NOW) && again_due(NOW + DAY, NOW + DAY));
        let everything = fast.owed(Extent::Everything, NOW + DAY);
        let (changed, again) = other.merge(everything, NOW + DAY);
        assert_eq!((changed.len(), again), (1, None));
        assert_eq!(fast, other);
        // The clock that refused it was wrong: asked for as soon as the date
        // can be taken.
        let slow = NOW + 7 * DAY + DAY / 2;
        let (_, again) = Latest::default().merge(sent.clone(), slow);
        assert_eq!(again, Some(NOW + 8 * DAY));
        assert_eq!(Latest::default().merge(sent, NOW + 8 * DAY).0.len(), 1);
        // Never a time a clock set back puts out of reach.
        assert!(again_due(NOW + 9 * DAY, NOW));
        let (_, never) = Latest::default().merge(vec![entry(4, &[1], u64::MAX, b"x")], NOW);
        assert_eq!(never, Some(NOW + DAY));
    }

    /// A clock ahead dated the success; the failure made after it wins on
    /// both devices, whether the date is taken (under a day) or not.
    #[test]
    fn a_failed_check_wins_over_an_earlier_success_dated_later() {
        for ahead in [3_600_000, 3 * MAX_AHEAD_MS] {
            let (mut fast, mut late) = (Latest::default(), Latest::default());
            fast.set(KIND_CHECK, &[1; 32], CHECK_MATCHED.to_vec(), NOW + ahead).unwrap();
            take(&mut late, &fast, NOW);
            late.set(KIND_CHECK, &[1; 32], CHECK_FAILED.to_vec(), NOW).unwrap();
            take(&mut fast, &late, NOW);
            for device in [&fast, &late] {
                assert_eq!(device.get(KIND_CHECK, &[1; 32]).unwrap().value, CHECK_FAILED, "{ahead} ms ahead");
            }
        }
    }

    #[test]
    fn an_unknown_kind_is_kept_and_passed_on() {
        let (mut old, mut third) = (Latest::default(), Latest::default());
        let mut newer = Latest::default();
        newer.set(77, b"some key", b"of a later version".to_vec(), NOW).unwrap();
        newer.set(KIND_PROFILE, &[250], b"likewise".to_vec(), NOW).unwrap();
        take(&mut old, &newer, NOW);
        take(&mut third, &old, NOW);
        assert_eq!(third, newer);
    }

    #[test]
    fn a_renewed_value_loses_to_a_change_made_since() {
        let (mut a, mut b) = (Latest::default(), Latest::default());
        a.set(4, &[6], b"1 picture".to_vec(), NOW).unwrap();
        take(&mut b, &a, NOW);
        b.set(4, &[6], b"0 other".to_vec(), NOW + 1).unwrap();
        a.renew(4, &[6], b"2 picture".to_vec());
        let renewed = a.clone();
        take(&mut a, &b, NOW + 2);
        assert_eq!(a.get(4, &[6]).unwrap().value, b"0 other");
        let mut c = Latest::default();
        c.set(4, &[6], b"1 picture".to_vec(), NOW).unwrap();
        assert_eq!(take(&mut c, &renewed, NOW).len(), 1, "alone, the renewal is taken");
    }

    #[test]
    fn what_was_there_before_dates_loses_to_any_change() {
        let mut l = Latest::default();
        l.seed(4, &[1], b"zzz".to_vec());
        let mut other = Latest::default();
        other.set(4, &[1], b"aaa".to_vec(), 1).unwrap();
        take(&mut l, &other, NOW);
        assert_eq!(l.get(4, &[1]).unwrap().value, b"aaa");
        l.seed(4, &[1], b"zzz".to_vec());
        assert_eq!(l.get(4, &[1]).unwrap().value, b"aaa");
    }

    #[test]
    fn nothing_prints_a_value() {
        let e = entry(4, &[6], 1, b"object-key");
        let list = LatestList::new(core::slice::from_ref(&e)).unwrap();
        let mut l = Latest::default();
        l.set(4, &[6], b"object-key".to_vec(), 1).unwrap();
        let bytes = format!("{:?}", b"object-key");
        for text in [format!("{e:?}"), format!("{list:?}"), format!("{l:?}")] {
            assert!(!text.contains("object-key") && !text.contains(&bytes[1..bytes.len() - 1]), "{text}");
        }
        assert!(LatestList(vec![9; 9]).entries().is_err(), "a damaged list is said, not empty");
    }
}

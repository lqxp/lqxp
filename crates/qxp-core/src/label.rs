//! Feed labels of the slot-bucket scheme.
//!
//! A 32-byte label is
//!
//! ```text
//! slot:16 ‖ class:1 ‖ tag:t ‖ random fill (111 - t bits) ‖ mac:128
//! ```
//!
//! `slot` is the low 16 bits of the server's slot index, `class` says
//! whether the epoch has more members than the small-class bound, and the
//! tag is a pseudorandom value per conversation, epoch and slot. A feed
//! connection watches the prefix `slot ‖ class ‖ tag` (17 + t bits) and so
//! receives every item of that bucket; members keep theirs after the MAC
//! check. The tag uses the full slot index, so it never repeats when the
//! 16-bit field wraps.
//!
//! The three keys of an epoch come from the MLS exporter once, and the tag
//! of each slot from HMAC-SHA-256 under the bucket key: OpenMLS exports
//! only from the current epoch, while a receiver needs tags of a past epoch
//! for later slots (a peer keeps writing in its old epoch until it sees the
//! commit). Exporter labels differ from every other exporter use, so values
//! of different purposes never coincide (RFC 9420 §8.5).

use std::num::NonZeroU64;
use std::ops::RangeInclusive;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{kdf, CoreError, Result};

/// MLS exporter labels of the three epoch keys.
pub const EXPORT_BUCKET: &str = "qxp/v2 bucket";
pub const EXPORT_MAC: &str = "qxp/v2 label mac";
pub const EXPORT_ENVELOPE: &str = "qxp/v2 envelope";
const TAG_INFO: &[u8] = b"qxp/v2 tag";
const ENVELOPE_INFO: &[u8] = b"qxp/v2 envelope key";
const SIGNAL_INFO: &[u8] = b"qxp/v2 signal key";

/// Longest tag: leaves 81 bits of random fill, so two labels of one bucket
/// collide with probability about n^2 / 2^82.
pub const MAX_TAG_BITS: u8 = 30;
/// Bits before the tag: the 16-bit slot and the class bit.
pub const TAG_OFFSET_BITS: u8 = 17;
const MAC_LEN: usize = 16;
/// Bits of `label[0..16]` after the tag offset: class excluded, tag and fill.
const BODY_BITS: u32 = 111;

/// Size class of a conversation in one epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Zeroize, Serialize, Deserialize)]
pub enum Class {
    /// At most the configured number of member devices.
    Small,
    Large,
}

impl Class {
    /// Class of an epoch with `members` leaves, `large_above` being the
    /// largest member count of the small class.
    #[must_use]
    pub fn of(members: usize, large_above: usize) -> Self {
        if members > large_above {
            Self::Large
        } else {
            Self::Small
        }
    }

    fn bit(self) -> u8 {
        match self {
            Self::Small => 0,
            Self::Large => 1,
        }
    }
}

/// Keys of one conversation epoch, computed once when the epoch starts.
/// Persisted: a past epoch's keys cannot be exported again.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct EpochKeys {
    #[zeroize(skip)]
    pub epoch: u64,
    #[zeroize(skip)]
    pub class: Class,
    bucket_key: [u8; 32],
    mac_key: [u8; 32],
    env_key: [u8; 32],
}

/// Same epoch, class and keys (compared in constant time).
impl PartialEq for EpochKeys {
    fn eq(&self, other: &Self) -> bool {
        let keys = |k: &Self| zeroize::Zeroizing::new([k.bucket_key, k.mac_key, k.env_key].concat());
        self.epoch == other.epoch && self.class == other.class && crate::kdf::ct_eq(&keys(self), &keys(other))
    }
}

impl Eq for EpochKeys {}

impl std::fmt::Debug for EpochKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpochKeys").field("epoch", &self.epoch).field("class", &self.class).finish_non_exhaustive()
    }
}

impl EpochKeys {
    /// Keys from the three exporter secrets of an epoch.
    #[must_use]
    pub fn from_secrets(epoch: u64, class: Class, bucket_key: [u8; 32], mac_key: [u8; 32], env_key: [u8; 32]) -> Self {
        Self { epoch, class, bucket_key, mac_key, env_key }
    }

    /// Tag of slot `slot` (full index), `bits` long.
    ///
    /// # Errors
    /// `Invalid` when `bits` is 0 or above [`MAX_TAG_BITS`].
    pub fn tag(&self, slot: u64, bits: u8) -> Result<u32> {
        check_tag_bits(bits)?;
        let mut mac = hmac(&self.bucket_key)?;
        mac.update(TAG_INFO);
        mac.update(&slot.to_be_bytes());
        let out = mac.finalize().into_bytes();
        let top = u32::from_be_bytes([out[0], out[1], out[2], out[3]]);
        Ok(top >> (32 - u32::from(bits)))
    }

    /// Watch entry of this conversation epoch for `slot`: the label prefix
    /// `(17 + bits, slot ‖ class ‖ tag)`, left-aligned in a u64 as in
    /// [`prefix`].
    ///
    /// # Errors
    /// `Invalid` for a tag length out of range.
    pub fn entry(&self, slot: u64, bits: u8) -> Result<(u8, u64)> {
        let tag = u64::from(self.tag(slot, bits)?);
        let total = TAG_OFFSET_BITS + bits;
        let value = (slot & 0xffff) << 48 | u64::from(self.class.bit()) << 47 | tag << (47 - u32::from(bits));
        Ok((total, value))
    }

    /// A new label for `slot` with a random fill from the OS CSPRNG.
    ///
    /// # Errors
    /// `Invalid` for a tag length out of range; `Random` when the OS
    /// generator fails.
    pub fn make_label(&self, slot: u64, bits: u8) -> Result<[u8; 32]> {
        self.make_label_with_fill(slot, bits, kdf::random::<16>()?)
    }

    /// [`EpochKeys::make_label`] with a given fill (known-answer tests).
    /// Only the low `111 - bits` bits of `fill` are used.
    ///
    /// # Errors
    /// `Invalid` for a tag length out of range.
    pub fn make_label_with_fill(&self, slot: u64, bits: u8, fill: [u8; 16]) -> Result<[u8; 32]> {
        let tag = u128::from(self.tag(slot, bits)?);
        let fill_bits = BODY_BITS - u32::from(bits);
        let head = u128::from(slot & 0xffff) << 112
            | u128::from(self.class.bit()) << 111
            | tag << fill_bits
            | u128::from_be_bytes(fill) & ((1u128 << fill_bits) - 1);
        let mut label = [0u8; 32];
        label[..16].copy_from_slice(&head.to_be_bytes());
        let mac = self.mac(&label[..16])?;
        label[16..].copy_from_slice(&mac);
        Ok(label)
    }

    /// True when the MAC of `label` is ours (constant-time comparison).
    #[must_use]
    pub fn matches(&self, label: &[u8; 32]) -> bool {
        self.mac(&label[..16]).is_ok_and(|mac| kdf::ct_eq(&mac, &label[16..]))
    }

    /// Envelope key of the item deposited under `label`.
    ///
    /// # Errors
    /// Never in practice (HKDF output of 32 bytes).
    pub fn envelope_key(&self, label: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let mut info = [0u8; ENVELOPE_INFO.len() + 32];
        info[..ENVELOPE_INFO.len()].copy_from_slice(ENVELOPE_INFO);
        info[ENVELOPE_INFO.len()..].copy_from_slice(label);
        Ok(Zeroizing::new(kdf::hkdf::<32>(&self.env_key, b"", &info)?))
    }

    /// Key of a typing signal relayed under `label` ([`crate::signal`]):
    /// never the envelope key of an item under the same label.
    ///
    /// # Errors
    /// Never in practice (HKDF output of 32 bytes).
    pub fn signal_key(&self, label: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let mut info = [0u8; SIGNAL_INFO.len() + 32];
        info[..SIGNAL_INFO.len()].copy_from_slice(SIGNAL_INFO);
        info[SIGNAL_INFO.len()..].copy_from_slice(label);
        Ok(Zeroizing::new(kdf::hkdf::<32>(&self.env_key, b"", &info)?))
    }

    fn mac(&self, head: &[u8]) -> Result<[u8; MAC_LEN]> {
        let mut mac = hmac(&self.mac_key)?;
        mac.update(head);
        let out = mac.finalize().into_bytes();
        let mut short = [0u8; MAC_LEN];
        short.copy_from_slice(&out[..MAC_LEN]);
        Ok(short)
    }
}

fn hmac(key: &[u8; 32]) -> Result<Hmac<Sha256>> {
    <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| CoreError::Invalid)
}

fn check_tag_bits(bits: u8) -> Result<()> {
    if bits == 0 || bits > MAX_TAG_BITS {
        return Err(CoreError::Invalid);
    }
    Ok(())
}

/// Smallest and largest small-class tag length the configuration may set.
pub const MIN_BUCKET_BITS: u8 = 8;
pub const MAX_BUCKET_BITS: u8 = 24;
/// Shortest slot: tests run slots of a few seconds.
pub const MIN_SLOT_MS: u64 = 1_000;

/// Slot and bucket parameters as written in a configuration, before
/// [`SlotParams::new`] checks them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotSettings {
    pub slot_ms: u64,
    pub rotation_window_ms: u64,
    pub bucket_bits_small: u8,
    pub bucket_bits_large_extra: u8,
    pub large_class_devices: u32,
    pub bucket_bits_since_slot: u64,
    pub previous_bucket_bits_small: u8,
}

/// Defaults: b = ceil(log2(30 x items_per_hour / 2.5)) gives 14 at 1 000
/// online clients (16 at 5 000), so that an idle client receives about 2.5
/// foreign items an hour; the large class gets 6 more bits above 32 member
/// devices; hour slots rotated in the 2 minutes around the boundary.
pub const PROVISIONAL_SLOT_SETTINGS: SlotSettings = SlotSettings {
    slot_ms: 3_600_000,
    rotation_window_ms: 120_000,
    bucket_bits_small: 14,
    bucket_bits_large_extra: 6,
    large_class_devices: 32,
    bucket_bits_since_slot: 0,
    previous_bucket_bits_small: 14,
};

/// Checked slot and bucket parameters. The small-class tag length changes
/// only at a slot boundary: slots before `bucket_bits_since_slot` keep the
/// previous length, so labels of the slot in progress stay valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotParams {
    slot_ms: NonZeroU64,
    rotation_window_ms: u64,
    bits_small: u8,
    bits_large_extra: u8,
    large_class_devices: u32,
    bits_since_slot: u64,
    previous_bits_small: u8,
}

impl SlotParams {
    /// # Errors
    /// The name of the first setting out of range.
    pub fn new(s: SlotSettings) -> std::result::Result<Self, &'static str> {
        let slot_ms = NonZeroU64::new(s.slot_ms).filter(|ms| ms.get() >= MIN_SLOT_MS).ok_or("slot_ms: 1 000 ms at least")?;
        if s.rotation_window_ms > s.slot_ms / 4 {
            return Err("rotation_window_ms: a quarter of slot_ms at most");
        }
        let bucket_bits = MIN_BUCKET_BITS..=MAX_BUCKET_BITS;
        if !bucket_bits.contains(&s.bucket_bits_small) || !bucket_bits.contains(&s.previous_bucket_bits_small) {
            return Err("bucket_bits_small: 8 to 24 bits");
        }
        if s.bucket_bits_large_extra > MAX_TAG_BITS - MAX_BUCKET_BITS {
            return Err("bucket_bits_large_extra: tags of 30 bits at most");
        }
        // A 1:1 conversation always has two member devices.
        if s.large_class_devices < 2 {
            return Err("large_class_devices: 2 at least");
        }
        Ok(Self {
            slot_ms,
            rotation_window_ms: s.rotation_window_ms,
            bits_small: s.bucket_bits_small,
            bits_large_extra: s.bucket_bits_large_extra,
            large_class_devices: s.large_class_devices,
            bits_since_slot: s.bucket_bits_since_slot,
            previous_bits_small: s.previous_bucket_bits_small,
        })
    }

    #[must_use]
    pub fn slot_ms(&self) -> NonZeroU64 {
        self.slot_ms
    }

    #[must_use]
    pub fn rotation_window_ms(&self) -> u64 {
        self.rotation_window_ms
    }

    /// Server time at which `slot` starts.
    #[must_use]
    pub fn slot_start_ms(&self, slot: u64) -> u64 {
        slot.saturating_mul(self.slot_ms.get())
    }

    /// The slots a live feed connection may be opened for at `server_ms`:
    /// the current one, and the next one inside the rotation window before
    /// it starts. A connection for any other slot is refused.
    #[must_use]
    pub fn live_slots_at(&self, server_ms: u64) -> RangeInclusive<u64> {
        let now = slot_index(server_ms, self.slot_ms);
        let next = now.saturating_add(1);
        let opens = self.slot_start_ms(next).saturating_sub(self.rotation_window_ms);
        now..=if server_ms >= opens { next } else { now }
    }

    /// Server time at which the Poste closes the live connection of `slot`:
    /// the end of the slot plus the rotation window, so items sealed in it
    /// just before its end still reach the connection.
    #[must_use]
    pub fn live_close_ms(&self, slot: u64) -> u64 {
        self.slot_start_ms(slot.saturating_add(1)).saturating_add(self.rotation_window_ms)
    }

    /// Class of an epoch with `members` leaves.
    #[must_use]
    pub fn class_of(&self, members: usize) -> Class {
        Class::of(members, self.large_class_devices())
    }

    /// Largest member count of the small class.
    #[must_use]
    pub fn large_class_devices(&self) -> usize {
        usize::try_from(self.large_class_devices).unwrap_or(usize::MAX)
    }

    /// Tag length of `class` in slot `slot` (full index).
    #[must_use]
    pub fn tag_bits(&self, slot: u64, class: Class) -> u8 {
        let small = if slot >= self.bits_since_slot { self.bits_small } else { self.previous_bits_small };
        match class {
            Class::Small => small,
            Class::Large => small + self.bits_large_extra,
        }
    }
}

/// Earlier slots whose entries a catch-up connection may ask for what a
/// client missed: under half the 16-bit slot field, so the Poste
/// never takes a slot for one 65 536 slots away, and a later slot never
/// passes for an earlier one.
pub const CATCH_UP_SLOTS: u64 = 32_767;

/// Slot index of a server time.
#[must_use]
pub fn slot_index(server_ms: u64, slot_ms: NonZeroU64) -> u64 {
    server_ms / slot_ms
}

/// The 16-bit slot field of a label.
#[must_use]
pub fn label_slot(label: &[u8; 32]) -> u16 {
    u16::from_be_bytes([label[0], label[1]])
}

/// The full slot index whose low 16 bits are `field`: the latest one not
/// after `latest`.
#[must_use]
pub fn full_slot(field: u16, latest: u64) -> u64 {
    let low = (latest & 0xffff) as u16;
    latest.saturating_sub(u64::from(low.wrapping_sub(field)))
}

/// The first `bits` bits of `label`, left-aligned in a u64 with the bits
/// below them zero: the form of a watch entry.
///
/// # Errors
/// `Invalid` when `bits` is not in `1..=64`.
pub fn prefix(label: &[u8; 32], bits: u8) -> Result<(u8, u64)> {
    if !(1..=64).contains(&bits) {
        return Err(CoreError::Invalid);
    }
    let mut head = [0u8; 8];
    head.copy_from_slice(&label[..8]);
    let mask = u64::MAX << (64 - u32::from(bits));
    Ok((bits, u64::from_be_bytes(head) & mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(class: Class) -> EpochKeys {
        EpochKeys::from_secrets(3, class, [1; 32], [2; 32], [3; 32])
    }

    #[test]
    fn label_layout_entry_and_mac() {
        for class in [Class::Small, Class::Large] {
            let k = keys(class);
            for bits in [1, 14, 16, 24, MAX_TAG_BITS] {
                let slot = 0x1_2345_6789;
                let label = k.make_label(slot, bits).unwrap();
                assert_eq!(label_slot(&label), 0x6789);
                assert_eq!(label[2] >> 7, u8::from(class == Class::Large));
                let entry = k.entry(slot, bits).unwrap();
                assert_eq!(prefix(&label, entry.0).unwrap(), entry);
                assert!(k.matches(&label));
                // Every bit of the label is covered by the MAC.
                for bit in 0..256 {
                    let mut bad = label;
                    bad[bit / 8] ^= 0x80 >> (bit % 8);
                    assert!(!k.matches(&bad), "bit {bit}");
                }
            }
        }
    }

    #[test]
    fn fill_is_random_and_never_touches_the_tag() {
        let k = keys(Class::Small);
        let a = k.make_label(7, 16).unwrap();
        let b = k.make_label(7, 16).unwrap();
        assert_ne!(a, b);
        assert_eq!(prefix(&a, 33).unwrap(), prefix(&b, 33).unwrap());
        let ones = k.make_label_with_fill(7, 16, [0xff; 16]).unwrap();
        let zeros = k.make_label_with_fill(7, 16, [0; 16]).unwrap();
        assert_eq!(prefix(&ones, 33).unwrap(), prefix(&zeros, 33).unwrap());
        // Fill starts right after the tag and runs to byte 16.
        assert_eq!(ones[4] & 0x7f, 0x7f);
        assert_eq!(ones[15], 0xff);
        assert_eq!(zeros[4] & 0x7f, 0);
    }

    #[test]
    fn tags_differ_per_slot_key_and_survive_the_slot_wrap() {
        let k = keys(Class::Small);
        let other = EpochKeys::from_secrets(3, Class::Small, [9; 32], [2; 32], [3; 32]);
        assert_ne!(k.tag(5, 24).unwrap(), other.tag(5, 24).unwrap());
        // Same 16-bit slot field, a different tag.
        assert_eq!(k.entry(5, 24).unwrap().1 >> 48, k.entry(5 + 65_536, 24).unwrap().1 >> 48);
        assert_ne!(k.tag(5, 24).unwrap(), k.tag(5 + 65_536, 24).unwrap());
        // A shorter tag is the top of the longer one.
        assert_eq!(k.tag(5, 24).unwrap() >> 10, k.tag(5, 14).unwrap());
        assert!(k.tag(5, 24).unwrap() < 1 << 24);
    }

    #[test]
    fn keys_of_other_epochs_neither_match_nor_open() {
        let k = keys(Class::Small);
        let label = k.make_label(1, 14).unwrap();
        let mac_other = EpochKeys::from_secrets(3, Class::Small, [1; 32], [4; 32], [3; 32]);
        assert!(!mac_other.matches(&label));
        let env_other = EpochKeys::from_secrets(3, Class::Small, [1; 32], [2; 32], [5; 32]);
        assert_ne!(*k.envelope_key(&label).unwrap(), *env_other.envelope_key(&label).unwrap());
        let label2 = k.make_label(1, 14).unwrap();
        assert_ne!(*k.envelope_key(&label).unwrap(), *k.envelope_key(&label2).unwrap());
    }

    #[test]
    fn hostile_lengths_are_refused() {
        let k = keys(Class::Large);
        for bits in [0, MAX_TAG_BITS + 1, u8::MAX] {
            assert_eq!(k.tag(1, bits), Err(CoreError::Invalid));
            assert_eq!(k.make_label(1, bits).err(), Some(CoreError::Invalid));
            assert_eq!(k.entry(1, bits).err(), Some(CoreError::Invalid));
        }
        let label = [0xff; 32];
        assert_eq!(prefix(&label, 0).err(), Some(CoreError::Invalid));
        assert_eq!(prefix(&label, 65).err(), Some(CoreError::Invalid));
        assert_eq!(prefix(&label, 64).unwrap(), (64, u64::MAX));
        assert_eq!(prefix(&label, 1).unwrap(), (1, 1 << 63));
    }

    #[test]
    fn slot_settings_are_checked() {
        let ok = PROVISIONAL_SLOT_SETTINGS;
        let p = SlotParams::new(ok).unwrap();
        assert_eq!((p.slot_ms().get(), p.rotation_window_ms()), (3_600_000, 120_000));
        assert_eq!((p.tag_bits(7, Class::Small), p.tag_bits(7, Class::Large)), (14, 20));
        assert_eq!((p.class_of(32), p.class_of(33)), (Class::Small, Class::Large));
        let refused = [
            SlotSettings { slot_ms: 0, ..ok },
            SlotSettings { slot_ms: 999, rotation_window_ms: 0, ..ok },
            SlotSettings { rotation_window_ms: 900_001, ..ok },
            SlotSettings { bucket_bits_small: 7, ..ok },
            SlotSettings { bucket_bits_small: 25, ..ok },
            SlotSettings { previous_bucket_bits_small: 0, ..ok },
            SlotSettings { bucket_bits_large_extra: 7, ..ok },
            SlotSettings { bucket_bits_large_extra: u8::MAX, ..ok },
            SlotSettings { large_class_devices: 1, ..ok },
        ];
        for s in refused {
            assert!(SlotParams::new(s).is_err(), "{s:?}");
        }
        let edge = SlotSettings { slot_ms: 1_000, rotation_window_ms: 250, bucket_bits_small: 24, previous_bucket_bits_small: 8, ..ok };
        assert_eq!(SlotParams::new(edge).unwrap().tag_bits(0, Class::Large), MAX_TAG_BITS);
    }

    #[test]
    fn bucket_bits_change_only_from_their_slot() {
        let p = SlotParams::new(SlotSettings {
            bucket_bits_small: 16,
            previous_bucket_bits_small: 14,
            bucket_bits_since_slot: 100,
            ..PROVISIONAL_SLOT_SETTINGS
        })
        .unwrap();
        assert_eq!(p.tag_bits(99, Class::Small), 14);
        assert_eq!(p.tag_bits(100, Class::Small), 16);
        assert_eq!(p.tag_bits(99, Class::Large), 20);
        assert_eq!(p.tag_bits(100, Class::Large), 22);
    }

    #[test]
    fn full_slot_from_the_label_field() {
        assert_eq!(full_slot(0x0005, 0x3_0007), 0x3_0005);
        assert_eq!(full_slot(0x0007, 0x3_0007), 0x3_0007);
        // Across the wrap of the field: the previous cycle.
        assert_eq!(full_slot(0xffff, 0x3_0001), 0x2_ffff);
        assert_eq!(full_slot(0x0008, 0x3_0007), 0x2_0008);
        assert_eq!(full_slot(9, 3), 0);
    }

    #[test]
    fn slot_index_and_class() {
        let hour = NonZeroU64::new(3_600_000).unwrap();
        assert_eq!(slot_index(0, hour), 0);
        assert_eq!(slot_index(3_599_999, hour), 0);
        assert_eq!(slot_index(3_600_000, hour), 1);
        assert_eq!(Class::of(32, 32), Class::Small);
        assert_eq!(Class::of(33, 32), Class::Large);
    }

    #[test]
    fn live_connections_open_in_the_window_and_close_after_it() {
        let p = SlotParams::new(SlotSettings { slot_ms: 6_000, rotation_window_ms: 1_500, ..PROVISIONAL_SLOT_SETTINGS }).unwrap();
        assert_eq!(p.live_slots_at(12_000), 2..=2);
        assert_eq!(p.live_slots_at(16_499), 2..=2);
        assert_eq!(p.live_slots_at(16_500), 2..=3);
        assert_eq!(p.live_slots_at(17_999), 2..=3);
        assert_eq!(p.live_slots_at(18_000), 3..=3);
        assert_eq!(p.live_close_ms(2), 19_500);
    }
}

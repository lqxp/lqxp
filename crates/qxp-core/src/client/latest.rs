//! What the account's devices keep alike ([`crate::household::sync::latest`]):
//! our profile, its pictures by address, and which contacts get the name
//! only. A device sends its changes in a household message; the device that
//! made one is also the one that sends the contacts the new profile.
//!
//! A device linked to the account knows nothing of the profile until the
//! others told it: until then it sends no contact a profile, which would
//! erase the picture and show everything to a contact that gets the name
//! only.

use zeroize::Zeroizing;

use super::profile::{address_entry, bounded, clean, own_blocks, quiet_until, FileSlot};
use super::{Client, ClientEvent};
use crate::backup::BackupStatus;
use crate::badge_look::{drawn, BadgeLook, BadgeStyle, MAX_BESIDE_NAME};
use crate::content;
use crate::household::sync::latest::{again_due, Entry, Extent, LatestList, CHECK_MATCHED, KIND_CHECK, KIND_PROFILE};
use crate::household::sync::SyncMessage;
use crate::model::{
    ConversationId, ProfileExtraContent, ProfileSharing, SeedColor, Status, MAX_BIO_BYTES, MAX_DISPLAY_NAME_CHARS, MAX_PRONOUNS_BYTES,
    MAX_STATUS_TEXT_BYTES,
};
use crate::{kdf, CoreError, Result};

/// Keys of the profile's entries.
const NAME: u8 = 1;
/// Postcard `(bio, pronouns, colour)`, each optional.
const ABOUT: u8 = 2;
/// Postcard of an optional [`BackupStatus`].
const STATUS: u8 = 3;
/// [`content::page_body`].
const PAGE: u8 = 4;
/// Names of the badges to show, each followed by a line feed.
const BADGES: u8 = 5;
/// [`crate::badge_look`], empty for the default.
const BADGE_LOOK: u8 = 10;
/// Then the contact's key: 0 everything, 1 the name only (the larger one,
/// so that it wins between two changes of one date).
const SHARING: u8 = 9;

/// Most badges chosen, and the longest name of one.
const MAX_CHOSEN_BADGES: usize = MAX_BESIDE_NAME;
const MAX_BADGE_NAME: usize = 32;
/// A device that received nothing asks again after this.
const ASK_AGAIN_MS: u64 = 86_400_000;
/// Away longer than this, a device may have missed changes: the Poste keeps
/// them 7 days, and they are sent once.
const MISSED_AFTER_MS: u64 = 6 * 86_400_000;
/// It then sends no profile until another device told it everything, or
/// this long: that device may never come back.
const HOLD_PROFILE_MS: u64 = 7 * 86_400_000;

fn sharing_key(peer_key: &[u8; 32]) -> Vec<u8> {
    [&[SHARING][..], peer_key].concat()
}

/// The address of a picture, a banner or a voice hello.
fn is_file(e: &Entry) -> bool {
    e.kind == KIND_PROFILE && FileSlot::ALL.iter().any(|s| e.key == [s.entry_key()])
}

fn badge_names(value: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(value).ok()?;
    let names: Vec<String> = text.split_terminator('\n').map(str::to_owned).collect();
    let name_ok = |n: &String| (1..=MAX_BADGE_NAME).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b));
    let twice = names.iter().enumerate().any(|(i, n)| names[..i].contains(n));
    (names.len() <= MAX_CHOSEN_BADGES && !twice && names.iter().all(name_ok)).then_some(names)
}

impl Client {
    /// This device was linked to the account and has not received its
    /// state from the other devices yet.
    pub(super) fn awaits_account_state(&self) -> bool {
        self.state.ext.household_seat.is_some() && !self.household_authority() && !self.state.ext.latest_received
    }

    /// Whether a profile sent now could say something false: another device
    /// of the account may have changed what this one did not receive (an old
    /// picture, or everything to a contact that now gets the name only,
    /// would leave), or our pictures came back from a backup and are not put
    /// yet (without them the contacts erase the ones they have).
    pub(super) fn holds_profile(&self) -> bool {
        self.awaits_account_state() || self.behind() || self.missed_days() || self.restores_pictures()
    }

    fn behind(&self) -> bool {
        let now = self.entries_now_ms();
        self.other_devices() > 0 && self.state.ext.latest_behind_ms.is_some_and(|since| now.abs_diff(since) < HOLD_PROFILE_MS)
    }

    fn other_devices(&self) -> usize {
        if self.state.ext.household_seat.is_none() { 0 } else { self.state.ext.household_devices.iter().filter(|d| !d.this_device).count() }
    }

    /// Whether the oldest slot not read yet is older than the changes the
    /// Poste is sure to have kept.
    fn missed_days(&self) -> bool {
        let floor = self.state.ext.watch_from_slot.map(|s| self.slots.slot_start_ms(s));
        self.other_devices() > 0 && floor.is_some_and(|at| at.saturating_add(MISSED_AFTER_MS) < self.entries_now_ms())
    }

    /// A connection opened: a device away for days asks the others.
    pub(super) fn note_absence(&mut self) {
        if self.missed_days() {
            self.changes_missed();
        }
    }

    /// Changes of the other devices may be lost: all of theirs is asked for.
    pub(super) fn changes_missed(&mut self) {
        if self.other_devices() > 0 {
            let now = self.entries_now_ms();
            (self.state.ext.latest_behind_ms, self.state.ext.latest_again_ms) = (Some(now), Some(now));
            self.dirty = true;
        }
    }

    /// Whether this device may answer for the account. One that missed
    /// changes waits until it was told them, unless the device that asks is
    /// the only other one: nobody then knows more.
    fn answers(&self) -> bool {
        self.state.ext.latest_wanted && (!self.behind() || self.other_devices() == 1)
    }

    /// Clears a status this version cannot read: the user saved the profile
    /// as it shows, without a status. False when there is none.
    pub(super) fn clear_later_status(&mut self) -> Result<bool> {
        let none = postcard::to_allocvec(&None::<BackupStatus>).map_err(|_| CoreError::Serialization)?;
        let later = self.state.ext.profile.status.is_none() && self.state.ext.latest.get(KIND_PROFILE, &[STATUS]).is_some_and(|e| e.value != none);
        if later {
            self.date_change(&[STATUS], none)?;
        }
        Ok(later)
    }

    /// The parts of the profile that one [`Self::set_profile`] may change.
    fn profile_parts(&self) -> Result<Vec<(u8, Vec<u8>)>> {
        let p = &self.state.ext.profile;
        let status = p.status.as_ref().map(BackupStatus::from);
        let page = ProfileExtraContent { blocks: p.blocks.clone(), layout: p.layout.unwrap_or_default(), picture_shape: p.picture_shape.unwrap_or_default(), ..ProfileExtraContent::default() };
        let bad = |_| CoreError::Serialization;
        Ok(vec![
            (NAME, self.state.display_name.clone().into_bytes()),
            (ABOUT, postcard::to_allocvec(&(&p.bio, &p.pronouns, &p.accent)).map_err(bad)?),
            (STATUS, postcard::to_allocvec(&status).map_err(bad)?),
            (PAGE, content::page_body(&page)),
        ])
    }

    /// Runs a change of the profile and dates the parts it changed.
    pub(super) fn dating_profile(&mut self, change: impl FnOnce(&mut Self)) -> Result<()> {
        let before = self.profile_parts()?;
        change(self);
        for (new, old) in self.profile_parts()?.into_iter().zip(before) {
            if new != old {
                self.date_change(&[new.0], new.1)?;
            }
        }
        Ok(())
    }

    /// Dates a change of the profile entry `key` made here.
    pub(super) fn date_change(&mut self, key: &[u8], value: Vec<u8>) -> Result<()> {
        let now = self.entries_now_ms();
        self.dirty = true;
        self.state.ext.latest.set(KIND_PROFILE, key, value, now)
    }

    /// The entries of what this device has: those missing from the list
    /// were never dated (a state of an earlier version, or one restored),
    /// and any dated change wins over them.
    fn undated(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if self.state.display_name.is_empty() || self.awaits_account_state() {
            return Ok(Vec::new());
        }
        let mut seeds: Vec<(Vec<u8>, Vec<u8>)> = self.profile_parts()?.into_iter().map(|(k, v)| (vec![k], v)).collect();
        for slot in FileSlot::ALL {
            if let Some(value) = slot.own(&self.state.ext).and_then(address_entry) {
                seeds.push((vec![slot.entry_key()], value));
            }
        }
        for c in &self.state.contacts {
            let id = Self::conversation_of(&c.id).ok();
            let kept = self.state.ext.conversation_settings.iter().find(|(s, _)| Some(*s) == id);
            if kept.is_some_and(|(_, s)| s.profile == ProfileSharing::NameOnly) {
                seeds.push((sharing_key(&c.peer_ik), vec![1]));
            }
        }
        Ok(seeds)
    }

    fn seed_latest(&mut self) -> Result<()> {
        for (key, value) in self.undated()? {
            self.state.ext.latest.seed(KIND_PROFILE, &key, value);
        }
        Ok(())
    }

    /// Everything the devices keep alike, for a transfer to a new device,
    /// or without the pictures for a backup.
    pub(super) fn latest_entries(&self, pictures: bool) -> Result<Vec<Entry>> {
        let mut all = self.state.ext.latest.clone();
        for (key, value) in self.undated()? {
            all.seed(KIND_PROFILE, &key, value);
        }
        Ok(all.entries().iter().filter(|e| pictures || !is_file(e)).cloned().collect())
    }

    /// Whether to ask the other devices for all they have: a device that
    /// awaits it or missed changes, and one that had to refuse an entry for
    /// its date or its size.
    fn latest_asks(&self) -> bool {
        match self.state.ext.latest_again_ms {
            Some(at) => again_due(at, self.entries_now_ms()),
            None => self.awaits_account_state(),
        }
    }

    /// Whether the other devices are owed a message.
    pub(super) fn latest_owed(&self) -> bool {
        let ext = &self.state.ext;
        self.latest_asks()
            || (!self.awaits_account_state()
                && (self.answers() || ext.latest.owes() || (ext.latest.is_empty() && !self.state.display_name.is_empty())))
    }

    /// The next household message about the entries, and what it holds.
    pub(super) fn latest_message(&mut self) -> Result<(Zeroizing<Vec<u8>>, Extent, Vec<Entry>)> {
        self.seed_latest()?;
        let now = self.entries_now_ms();
        let extent = match (self.latest_asks(), self.answers()) {
            (true, _) => Extent::Ask,
            (false, true) => Extent::Everything,
            (false, false) => Extent::Changes,
        };
        let entries = if extent == Extent::Ask { Vec::new() } else { self.state.ext.latest.owed(extent, now) };
        Ok((SyncMessage::Latest(extent, entries.clone()).encode()?, extent, entries))
    }

    pub(super) fn latest_sent(&mut self, extent: Extent, sent: &[Entry]) {
        match extent {
            // Asked again in a day while nothing came.
            Extent::Ask => self.state.ext.latest_again_ms = (self.awaits_account_state() || self.behind()).then(|| self.entries_now_ms() + ASK_AGAIN_MS),
            Extent::Everything => self.state.ext.latest_wanted = false,
            Extent::Changes => {}
        }
        self.state.ext.latest.sent(sent);
        self.dirty = true;
    }

    /// This device was just linked to an account: what it held before is not
    /// the account's, and goes before anything of the others arrives. Only
    /// the checks that failed stay, for the others to learn them.
    pub(super) fn forget_account_state(&mut self) {
        let ext = &mut self.state.ext;
        let failed = |e: &&Entry| e.kind == KIND_CHECK && e.protects();
        ext.latest = ext.latest.entries().iter().filter(failed).cloned().collect::<Vec<_>>().into();
        ext.latest.owe_all();
        (ext.latest_received, ext.latest_wanted, ext.latest_again_ms) = (false, false, None);
        (ext.latest_behind_ms, ext.profile_sent_ms) = (None, 0);
        (ext.avatar, ext.banner, ext.voice_hello) = (None, None, None);
    }

    /// Takes the list of a backup or of a transfer; an empty one was written
    /// before it existed. One that does not read costs neither the restore
    /// nor the history, but it is said: it may have held a failed check.
    pub(super) fn take_latest_list(&mut self, extent: Extent, list: &LatestList) {
        match list.entries() {
            Ok(entries) if entries.is_empty() => {}
            Ok(entries) => self.take_latest(extent, entries),
            Err(e) => {
                self.drops.items_dropped += 1;
                self.last_error = Some(format!("settings and checks brought from elsewhere not read: {e}"));
            }
        }
    }

    /// Takes the entries of another device of the account, authenticated by
    /// the household group, a transfer or a backup. A failed check holds the
    /// contact here too; one that succeeded lifts nothing here.
    pub(super) fn take_latest(&mut self, extent: Extent, entries: Vec<Entry>) {
        self.dirty = true;
        let awaited = self.awaits_account_state();
        if extent == Extent::Ask {
            // One that awaits them itself has not everything to give.
            self.state.ext.latest_wanted |= !awaited;
            return;
        }
        if let Err(e) = self.seed_latest() {
            // The entries that came count all the same.
            self.last_error = Some(format!("own profile not listed: {e}"));
        }
        let now = self.entries_now_ms();
        let date = |c: &Self, e: &Entry| c.state.ext.latest.get(e.kind, &e.key).map(|e| e.changed_ms);
        let failed: Vec<(Vec<u8>, Option<u64>)> =
            entries.iter().filter(|e| e.kind == KIND_CHECK && e.value != CHECK_MATCHED).map(|e| (e.key.clone(), date(self, e))).collect();
        let protecting: Vec<(u8, Vec<u8>)> = entries.iter().filter(|e| e.protects()).map(|e| (e.kind, e.key.clone())).collect();
        let files: Vec<(Vec<u8>, Option<u64>)> = entries.iter().filter(|e| is_file(e)).map(|e| (e.key.clone(), date(self, e))).collect();
        let (changed, again) = self.state.ext.latest.merge(entries, now);
        if protecting.iter().any(|(kind, key)| self.state.ext.latest.get(*kind, key).is_none()) {
            self.last_error = Some("a block, a failed check or \"name only\" of another device found no room in the list".into());
        }
        self.hold_failed_checks(&failed);
        if extent == Extent::Everything {
            (self.state.ext.latest_again_ms, self.state.ext.latest_behind_ms) = (None, None);
            self.state.ext.latest_received |= awaited;
        }
        if let Some(at) = again {
            let ours = &mut self.state.ext.latest_again_ms;
            *ours = Some(ours.map_or(at, |o| o.min(at)));
        }
        for e in changed.iter().filter(|e| e.kind == KIND_PROFILE) {
            // One this version cannot read stays in the list, for the
            // devices that can.
            let _ = self.apply_profile_entry(e);
            // Renewed, a file keeps its date, and the device that put it
            // tells the contacts.
            if !files.contains(&(e.key.clone(), Some(e.changed_ms))) {
                self.tell_what_came(e);
            }
        }
        if changed.iter().any(|e| e.kind == KIND_PROFILE) {
            self.push_event(ClientEvent::OwnProfileChanged);
        }
    }

    /// The device that made a change tells the contacts, but it may be gone
    /// before it did, and a profile sent from here meanwhile, without the
    /// change, may be the last one they get.
    fn tell_what_came(&mut self, entry: &Entry) {
        match &entry.key[..] {
            [SHARING, peer @ ..] => {
                let of: Vec<String> = self.state.contacts.iter().filter(|c| c.peer_ik[..] == *peer).map(|c| c.id.clone()).collect();
                of.iter().for_each(|id| self.schedule_profile(id));
            }
            [1..=8 | BADGE_LOOK] if self.state.ext.profile_sent_ms > entry.changed_ms => self.schedule_profiles(),
            _ => {}
        }
    }

    /// Holds the contacts of the failed checks that just came, each with the
    /// date known here `before`. A failure later than that one holds again,
    /// though the value is the same: the user may have gone on since. One
    /// the list had no room for holds too.
    fn hold_failed_checks(&mut self, before: &[(Vec<u8>, Option<u64>)]) {
        let latest = &self.state.ext.latest;
        let news = |key: &[u8], before: Option<u64>| latest.get(KIND_CHECK, key).is_none_or(|e| e.value != CHECK_MATCHED && Some(e.changed_ms) != before);
        let keys: Vec<&Vec<u8>> = before.iter().filter(|(key, at)| news(key, *at)).map(|(key, _)| key).collect();
        let ids: Vec<String> = self.state.contacts.iter().filter(|c| keys.iter().any(|k| k[..] == kdf::sha256(&[&c.peer_ik]))).map(|c| c.id.clone()).collect();
        for id in ids {
            self.hold_after_failure(&id);
        }
    }

    fn apply_profile_entry(&mut self, entry: &Entry) -> Result<()> {
        let bad = |_| CoreError::Invalid;
        let value = &entry.value[..];
        let Some((key, rest)) = entry.key.split_first() else {
            return Ok(());
        };
        match (*key, rest) {
            (NAME, []) => {
                let name = std::str::from_utf8(value).ok().and_then(|n| clean(n, false)).ok_or(CoreError::Invalid)?;
                if name.chars().count() > MAX_DISPLAY_NAME_CHARS {
                    return Err(CoreError::TooLarge);
                }
                self.state.display_name = name;
            }
            (ABOUT, []) => {
                let (bio, pronouns, accent): (Option<String>, Option<String>, Option<SeedColor>) = postcard::from_bytes(value).map_err(bad)?;
                let (bio, pronouns) = (bounded(bio, MAX_BIO_BYTES, true)?, bounded(pronouns, MAX_PRONOUNS_BYTES, false)?);
                let p = &mut self.state.ext.profile;
                (p.bio, p.pronouns, p.accent) = (bio, pronouns, accent);
            }
            (STATUS, []) => {
                let status: Option<BackupStatus> = postcard::from_bytes(value).map_err(bad)?;
                let before = quiet_until(self.state.ext.profile.status.as_ref());
                self.state.ext.profile.status = match status.and_then(|s| s.status()) {
                    None => None,
                    Some(s) => Some(Status { text: bounded(s.text, MAX_STATUS_TEXT_BYTES, false)?, ..s }),
                };
                // "Do not disturb" chosen on another device pauses this one too.
                self.follow_status(before);
            }
            (PAGE, []) => {
                let page = content::profile_page(value).ok_or(CoreError::Invalid)?;
                let p = &mut self.state.ext.profile;
                let number = |n: u32| Some(n).filter(|n| *n > 0);
                (p.blocks, p.layout, p.picture_shape) = (own_blocks(page.blocks)?, number(page.layout), number(page.picture_shape));
            }
            (key, []) => {
                if let Some(slot) = FileSlot::ALL.into_iter().find(|s| s.entry_key() == key) {
                    self.take_own_file(slot, value)?;
                }
            }
            // Read from the entry itself by `profile_sharing`: the
            // conversation may not exist here yet.
            _ => {}
        }
        Ok(())
    }

    /// What the contact of a conversation gets, when the user chose it on
    /// any device.
    pub(super) fn chosen_sharing(&self, conversation: ConversationId) -> Option<ProfileSharing> {
        let contact = self.state.contacts.iter().find(|c| Self::conversation_of(&c.id).ok() == Some(conversation))?;
        self.chosen_for(&contact.peer_ik)
    }

    pub(super) fn chosen_for(&self, peer_key: &[u8; 32]) -> Option<ProfileSharing> {
        let entry = self.state.ext.latest.get(KIND_PROFILE, &sharing_key(peer_key))?;
        // A choice this version does not know shares the least.
        Some(if entry.value == [0] { ProfileSharing::Full } else { ProfileSharing::NameOnly })
    }

    pub(super) fn date_sharing(&mut self, conversation: ConversationId, sharing: ProfileSharing) -> Result<()> {
        let contact = self.state.contacts.iter().find(|c| Self::conversation_of(&c.id).ok() == Some(conversation));
        match contact.map(|c| sharing_key(&c.peer_ik)) {
            Some(key) => self.date_change(&key, vec![u8::from(sharing == ProfileSharing::NameOnly)]),
            None => Ok(()),
        }
    }

    pub(super) fn forget_sharing(&mut self, peer_key: &[u8; 32]) {
        self.state.ext.latest.remove(KIND_PROFILE, &sharing_key(peer_key));
    }

    /// The badges the user wears, on every device; names only.
    #[must_use]
    pub fn chosen_badges(&self) -> Vec<String> {
        self.state.ext.latest.get(KIND_PROFILE, &[BADGES]).and_then(|e| badge_names(&e.value)).unwrap_or_default()
    }

    /// Chooses the badges to wear: at most three, `Invalid` for a name that
    /// is not one or stands twice. Nothing is asked or sent to a contact
    /// here.
    pub fn set_chosen_badges(&mut self, names: &[String]) -> Result<()> {
        let value: String = names.iter().map(|n| format!("{n}\n")).collect();
        if badge_names(value.as_bytes()).is_none_or(|read| read != names) {
            return Err(CoreError::Invalid);
        }
        if self.chosen_badges() == names {
            return Ok(());
        }
        self.date_change(&[BADGES], value.into_bytes())
    }
}

impl Client {
    /// Places and colours of our badges; the default for one of a later
    /// version, which stays until it is replaced.
    #[must_use]
    pub fn badge_look(&self) -> BadgeLook {
        BadgeLook::decode(&self.sent_badge_look()).ok().flatten().unwrap_or_default()
    }

    /// Arranges and colours our badges, for every contact that gets more
    /// than the name. `Invalid` or `TooLarge` for what
    /// [`BadgeLook::encode`] refuses.
    pub fn set_badge_look(&mut self, look: &BadgeLook) -> Result<()> {
        let value = look.encode()?;
        if self.sent_badge_look() == value {
            return Ok(());
        }
        self.date_change(&[BADGE_LOOK], value)?;
        self.schedule_profiles();
        Ok(())
    }

    /// The look as contacts get it; none for one they would refuse.
    pub(super) fn sent_badge_look(&self) -> Vec<u8> {
        let kept = self.state.ext.latest.get(KIND_PROFILE, &[BADGE_LOOK]).map(|e| e.value.clone()).unwrap_or_default();
        if BadgeLook::decode(&kept).is_ok() { kept } else { Vec::new() }
    }

    /// The contact's badges as they are to be drawn: only those of
    /// [`Self::contact_badges`], in the order, places and colours the
    /// contact chose.
    #[must_use]
    pub fn contact_badge_styles(&self, contact_id: &str) -> Vec<BadgeStyle> {
        let peer = self.state.ext.peer_profiles.iter().find(|p| p.contact_id == contact_id);
        drawn(peer.map_or(&[], |p| &p.badge_look), &self.contact_badges(contact_id))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use crate::client::bench::client;
    use crate::client::state::{HouseholdDevice, HouseholdSeat};
    use crate::client::Client;
    use crate::household::sync::latest::{Entry, Extent, CHECK_FAILED, CHECK_MATCHED, KIND_BLOCKED, KIND_CHECK, KIND_PROFILE};
    use crate::household::sync::SyncMessage;
    use crate::badge_look::{BadgeLook, BadgeStyle};
    use crate::model::{
        ConversationId, ConversationSettings, Profile, ProfileBlock, ProfileContent, ProfileExtraContent, ProfileSharing, Status, StatusKind,
    };
    use crate::CoreError;

    fn alice() -> Client {
        let mut c = client().unwrap();
        c.set_profile(Profile { display_name: "Alice".into(), bio: Some("bio".into()), blocks: vec![ProfileBlock::Badges], ..Profile::default() }).unwrap();
        c
    }

    /// `to` gets what `from` owes, as the household carries it.
    fn pass(from: &mut Client, to: &mut Client) {
        let (message, extent, entries) = from.latest_message().unwrap();
        from.latest_sent(extent, &entries);
        let SyncMessage::Latest(extent, entries) = SyncMessage::decode(&message).unwrap() else { panic!() };
        to.take_latest(extent, entries);
    }

    /// The conversation with the same contact on both devices.
    fn same_contact(a: &mut Client, b: &mut Client) -> ConversationId {
        let conversation = a.bench_conversation(1).unwrap().conversation;
        b.state.contacts.push(a.state.contacts[0].clone());
        conversation
    }

    /// `c` as one device of an account that has `others` more.
    fn in_household(mut c: Client, others: u8) -> Client {
        c.state.ext.household_seat = linked().state.ext.household_seat.clone();
        c.state.ext.latest_received = true;
        c.state.ext.household_devices = (0..=others)
            .map(|i| HouseholdDevice { key_hash: [i; 32], name: format!("device {i}"), added_day: 1, this_device: i == 0 })
            .collect();
        c
    }

    fn away(c: &mut Client, days: u64) {
        c.state.ext.watch_from_slot = Some(crate::label::slot_index(c.now() - days * 86_400_000, c.slots.slot_ms()));
        c.note_absence();
    }

    fn back(c: &mut Client) {
        c.state.ext.watch_from_slot = Some(c.slot_now());
    }

    fn planned(c: &Client) -> usize {
        c.state.ext.profile_due.len()
    }

    /// H1: what it missed while away is asked for, and its old profile does
    /// not leave before the answer.
    #[test]
    fn a_device_away_for_days_asks_before_it_tells_a_contact() {
        let (mut phone, mut laptop) = (in_household(alice(), 1), in_household(alice(), 1));
        let conversation = same_contact(&mut phone, &mut laptop);
        for c in [&mut phone, &mut laptop] {
            c.seed_latest().unwrap();
            let all = c.state.ext.latest.entries().to_vec();
            c.state.ext.latest.sent(&all);
        }
        away(&mut laptop, 5);
        assert!(!laptop.latest_owed() && !laptop.holds_profile());
        away(&mut laptop, 30);
        assert!(laptop.holds_profile() && laptop.latest_owed());
        back(&mut laptop);
        assert!(laptop.holds_profile(), "the slots read, the changes older than them are still missing");
        // Sent once, a month ago.
        let settings = phone.conversation_settings(conversation).unwrap();
        phone.set_conversation_settings(conversation, ConversationSettings { profile: ProfileSharing::NameOnly, ..settings }).unwrap();
        let sent = phone.state.ext.latest.entries().to_vec();
        phone.state.ext.latest.sent(&sent);
        pass(&mut laptop, &mut phone);
        assert!(laptop.holds_profile() && !laptop.latest_owed(), "asked once a day");
        pass(&mut phone, &mut laptop);
        assert!(!laptop.holds_profile());
        assert_eq!(laptop.shared_profile(&conversation.to_text()).0.bio, None);

        // Alone, or with nobody to answer for a week, it goes on.
        let mut only = in_household(alice(), 0);
        away(&mut only, 30);
        assert!(!only.holds_profile() && only.state.ext.latest_again_ms.is_none());
        away(&mut laptop, 30);
        back(&mut laptop);
        laptop.state.ext.latest_behind_ms = Some(laptop.now() - 7 * 86_400_000);
        assert!(!laptop.holds_profile());
        // Slots the Poste could not give back count the same.
        laptop.changes_missed();
        assert!(laptop.holds_profile() && laptop.latest_owed());
    }

    #[test]
    fn the_device_of_the_account_waits_too() {
        let mut phone = in_household(alice(), 1);
        let device = crate::mls::Device::create(&phone.provider, phone.today()).unwrap();
        phone.device = Some(device);
        phone.state.ext.household_seat.as_mut().unwrap().identity_key = phone.identity_public().unwrap();
        phone.state.ext.latest_received = false;
        assert!(phone.household_authority() && !phone.holds_profile());
        away(&mut phone, 30);
        assert!(phone.holds_profile() && phone.latest_owed());
    }

    #[test]
    fn a_device_that_missed_changes_does_not_answer_for_the_others() {
        let mut tablet = in_household(alice(), 2);
        away(&mut tablet, 30);
        back(&mut tablet);
        tablet.latest_sent(Extent::Ask, &[]);
        tablet.take_latest(Extent::Ask, Vec::new());
        let (_, extent, _) = tablet.latest_message().unwrap();
        assert_eq!(extent, Extent::Changes, "a third device may know more");
        tablet.take_latest(Extent::Everything, alice().latest_entries(true).unwrap());
        assert_eq!(tablet.latest_message().unwrap().1, Extent::Everything, "told, it answers");
        // The only other one: nobody knows more, and both may be back from
        // the same holiday.
        let mut tablet = in_household(alice(), 1);
        away(&mut tablet, 30);
        tablet.latest_sent(Extent::Ask, &[]);
        tablet.take_latest(Extent::Ask, Vec::new());
        assert_eq!(tablet.latest_message().unwrap().1, Extent::Everything);
    }

    /// H2: the server gives one device a time years back.
    #[test]
    fn a_wrong_server_time_does_not_undo_name_only() {
        let (mut phone, mut laptop) = (alice(), alice());
        let conversation = same_contact(&mut phone, &mut laptop);
        let choose = |c: &mut Client, profile| {
            let settings = c.conversation_settings(conversation).unwrap();
            c.set_conversation_settings(conversation, ConversationSettings { profile, ..settings }).unwrap();
        };
        choose(&mut phone, ProfileSharing::NameOnly);
        choose(&mut phone, ProfileSharing::Full);
        for years in [-5, 5] {
            laptop.clock_offset_ms.set(years * 365 * 86_400_000);
            pass(&mut phone, &mut laptop);
            choose(&mut laptop, ProfileSharing::NameOnly);
            let status = Some(Status { kind: StatusKind::Busy, text: None, expires_at_ms: None });
            laptop.set_profile(Profile { status, ..laptop.profile() }).unwrap();
            pass(&mut laptop, &mut phone);
            assert_eq!(phone.conversation_settings(conversation).unwrap().profile, ProfileSharing::NameOnly, "{years}");
            assert_eq!(phone.profile().status.map(|s| s.kind), Some(StatusKind::Busy), "{years}");
            choose(&mut phone, ProfileSharing::Full);
            phone.set_profile(Profile { status: None, ..phone.profile() }).unwrap();
        }
        // An hour is the server's to correct.
        laptop.clock_offset_ms.set(3_600_000);
        assert_eq!(laptop.entries_now_ms(), laptop.now() + 3_600_000);
    }

    #[test]
    fn a_protection_without_room_is_said() {
        let mut c = alice();
        let key = |i: u32| [&[3; 28][..], &i.to_be_bytes()].concat();
        let full = (0..).take_while(|i| c.state.ext.latest.set(KIND_BLOCKED, &key(*i), vec![2], 1).is_ok()).count();
        assert!(full > 5_000);
        c.last_error = None;
        let sharing = Entry { kind: KIND_PROFILE, key: super::sharing_key(&[7; 32]), changed_ms: c.now(), value: vec![1], unsent: false };
        c.take_latest(Extent::Changes, vec![sharing]);
        assert!(c.last_error.is_some() && c.state.ext.latest_again_ms.is_some());
    }

    /// Each sent its own change before it had the other's. The one that
    /// gets a change older than its last profile sends once more.
    #[test]
    fn changes_made_at_once_both_reach_the_contacts() {
        let (mut phone, mut laptop) = (alice(), alice());
        let conversation = same_contact(&mut phone, &mut laptop);
        phone.set_profile(Profile { bio: Some("newer".into()), ..phone.profile() }).unwrap();
        let mut idle = alice();
        idle.state.contacts.push(laptop.state.contacts[0].clone());
        laptop.state.ext.profile_sent_ms = laptop.now() + 1_000;
        for c in [&mut laptop, &mut idle] {
            c.state.ext.profile_due.clear();
            c.take_latest(Extent::Changes, phone.latest_entries(true).unwrap());
        }
        assert_eq!((planned(&laptop), planned(&idle)), (1, 0), "only the one that sent a profile without it");
        // The device that chose "name only" may be gone before it told the
        // contact.
        let settings = phone.conversation_settings(conversation).unwrap();
        phone.set_conversation_settings(conversation, ConversationSettings { profile: ProfileSharing::NameOnly, ..settings }).unwrap();
        idle.take_latest(Extent::Changes, phone.latest_entries(true).unwrap());
        assert_eq!(planned(&idle), 1);
    }

    /// The bytes qxp-vectors writes by hand for keys 2 and 5.
    #[test]
    fn the_entries_have_the_bytes_of_the_vectors() {
        let mut c = alice();
        c.set_profile(Profile { pronouns: Some("elle".into()), accent: crate::model::SeedColor::new(0x67_50a4), ..c.profile() }).unwrap();
        c.set_chosen_badges(&["alpha".into(), "staff".into()]).unwrap();
        let value = |key: u8| c.state.ext.latest.get(KIND_PROFILE, &[key]).unwrap().value.clone();
        assert_eq!(value(2), b"\x01\x03bio\x01\x04elle\x01\xa4\xa1\x9d\x03");
        assert_eq!(value(5), b"alpha\nstaff\n");
    }

    #[test]
    fn a_name_set_alone_is_dated_and_wins_over_the_one_before() {
        let mut c = alice();
        c.set_display_name("Alice B.");
        let mut restored = client().unwrap();
        restored.take_latest(Extent::Changes, c.latest_entries(false).unwrap());
        assert_eq!(restored.profile().display_name, "Alice B.");
    }

    #[test]
    fn a_failed_check_is_passed_on_by_a_device_just_linked() {
        let (mut laptop, mut phone) = (linked(), alice());
        laptop.note_check(&[1; 32], CHECK_FAILED);
        laptop.note_check(&[2; 32], CHECK_MATCHED);
        laptop.forget_account_state();
        laptop.take_latest(Extent::Everything, phone.latest_entries(true).unwrap());
        pass(&mut laptop, &mut phone);
        assert!(phone.key_failed(&[1; 32]));
        assert!(phone.state.ext.latest.get(KIND_CHECK, &[2; 32]).is_none(), "a success is not the account's word");
    }

    /// A device of the household that is not the account's.
    fn linked() -> Client {
        let mut c = client().unwrap();
        c.state.ext.household_seat = Some(HouseholdSeat {
            identity_key: [9; 32],
            group_id: Vec::new(),
            signature_public: Vec::new(),
            credential: Vec::new(),
            removed: Vec::new(),
            removals: Vec::new(),
        });
        c.forget_account_state();
        c
    }

    #[test]
    fn a_new_device_waits_for_everything_not_for_a_part() {
        let (mut phone, mut laptop, mut tablet) = (alice(), linked(), linked());
        assert!(laptop.awaits_account_state() && laptop.latest_owed());
        // A change, then: the name is there, the rest may be missing.
        pass(&mut phone, &mut laptop);
        assert_eq!(laptop.profile().display_name, "Alice");
        assert!(laptop.awaits_account_state());
        // It asks once, then again a day later; another that awaits as well
        // has no answer.
        pass(&mut laptop, &mut tablet);
        assert!(!tablet.state.ext.latest_wanted);
        assert!(!laptop.latest_owed() && laptop.state.ext.latest_again_ms.is_some());
        laptop.state.ext.latest_again_ms = Some(laptop.server_now_ms());
        pass(&mut laptop, &mut phone);
        assert!(phone.latest_owed());
        pass(&mut phone, &mut laptop);
        assert!(!laptop.awaits_account_state() && !laptop.latest_owed() && !phone.latest_owed());
        assert_eq!(laptop.profile(), phone.profile());
        // A device without anything answers that it has nothing.
        let mut empty = client().unwrap();
        pass(&mut tablet, &mut empty);
        pass(&mut empty, &mut tablet);
        assert!(!tablet.awaits_account_state() && !empty.state.ext.latest_wanted);
    }

    #[test]
    fn an_entry_refused_for_its_date_is_asked_for_again() {
        let (mut phone, mut laptop) = (alice(), alice());
        let now = phone.server_now_ms();
        let days = 5 * 86_400_000;
        phone.state.ext.latest.set(KIND_PROFILE, &[1], b"Alice of 2099".to_vec(), now + days).unwrap();
        let entries = phone.state.ext.latest.entries().to_vec();
        phone.latest_sent(Extent::Changes, &entries);
        laptop.take_latest(Extent::Changes, entries);
        assert_eq!(laptop.profile().display_name, "Alice");
        let again = laptop.state.ext.latest_again_ms.unwrap();
        assert!(again > now && again <= laptop.server_now_ms() + 86_400_000);
        laptop.state.ext.latest_again_ms = Some(now);
        pass(&mut laptop, &mut phone);
        assert_eq!(laptop.state.ext.latest_again_ms, None);
        pass(&mut phone, &mut laptop);
        assert_eq!(laptop.profile().display_name, "Alice of 2099");
        assert_eq!(laptop.state.ext.latest_again_ms, None);
    }

    #[test]
    fn a_device_linked_again_forgets_what_it_held() {
        let mut c = linked();
        c.take_latest(Extent::Everything, alice().latest_entries(true).unwrap());
        c.state.ext.latest_again_ms = Some(1);
        c.forget_account_state();
        assert!(c.awaits_account_state() && c.latest_owed());
        assert!(c.state.ext.latest.is_empty());
    }

    #[test]
    fn changes_made_apart_on_two_devices_both_stand() {
        let (mut phone, mut laptop) = (alice(), client().unwrap());
        pass(&mut phone, &mut laptop);
        assert_eq!(laptop.profile(), phone.profile());
        assert!(!phone.latest_owed() && !laptop.latest_owed());
        // Both offline: the name and an arrangement of a later version on
        // one, the status and the badges on the other.
        phone.state.ext.profile.layout = Some(7);
        phone.set_profile(Profile { display_name: "Alice M.".into(), blocks: vec![ProfileBlock::Kers], ..phone.profile() }).unwrap();
        laptop.set_profile(Profile { status: Some(Status { kind: StatusKind::Invisible, text: None, expires_at_ms: None }), ..laptop.profile() }).unwrap();
        laptop.set_chosen_badges(&["alpha".into()]).unwrap();
        pass(&mut phone, &mut laptop);
        pass(&mut laptop, &mut phone);
        assert_eq!(phone.profile(), laptop.profile());
        let p = phone.profile();
        assert_eq!((p.display_name.as_str(), p.layout, p.blocks), ("Alice M.", Some(7), vec![ProfileBlock::Kers]));
        assert_eq!(p.status.map(|s| s.kind), Some(StatusKind::Invisible));
        assert_eq!(phone.chosen_badges(), ["alpha"]);
        assert!(!phone.latest_owed() && !laptop.latest_owed(), "the exchange ends");
    }

    #[test]
    fn a_profile_never_dated_loses_to_any_change_and_answers_who_asks() {
        // A state of an earlier version: a profile, no entry.
        let mut old = alice();
        old.state.ext.latest = Default::default();
        assert!(old.latest_owed());
        let mut other = alice();
        other.set_profile(Profile { bio: Some("newer".into()), ..other.profile() }).unwrap();
        pass(&mut other, &mut old);
        assert_eq!(old.profile().bio.as_deref(), Some("newer"));
        assert!(old.latest_owed(), "it has a status entry the other never dated");
        pass(&mut old, &mut other);
        assert!(!old.latest_owed());
        old.take_latest(Extent::Ask, Vec::new());
        let mut third = client().unwrap();
        pass(&mut old, &mut third);
        assert_eq!(third.profile(), old.profile());
    }

    #[test]
    fn values_this_version_cannot_read_change_nothing_and_are_passed_on() {
        let (mut a, mut third) = (alice(), client().unwrap());
        pass(&mut a, &mut third);
        let before = a.profile();
        let at = a.server_now_ms() + 1;
        let entry = |key: &[u8], value: &[u8]| Entry { kind: KIND_PROFILE, key: key.to_vec(), changed_ms: at, value: value.to_vec(), unsent: false };
        let entries = vec![
            entry(&[1], &"n".repeat(65).into_bytes()),
            entry(&[2], b"\xff\xff"),
            entry(&[3], &[1, 99, 0, 0]),
            entry(&[4], b"https://a.example"),
            entry(&[5], b"NOT A BADGE\n"),
            entry(&[6], b"\0\0\0\x09not a manifest"),
            entry(&[8], &[1]),
            entry(&[200], b"of a later version"),
        ];
        a.take_latest(Extent::Changes, entries.clone());
        assert_eq!(a.profile(), before);
        assert_eq!((a.avatar(), a.voice_hello(), a.chosen_badges().len()), (None, None, 0));
        a.take_latest(Extent::Ask, Vec::new());
        pass(&mut a, &mut third);
        assert!(entries.iter().all(|e| third.state.ext.latest.entries().contains(e)));
        // A change made here replaces the unreadable value.
        a.set_profile(Profile { display_name: "Alice B.".into(), ..a.profile() }).unwrap();
        pass(&mut a, &mut third);
        assert_eq!(third.profile().display_name, "Alice B.");
    }

    #[test]
    fn the_badge_look_follows_the_account_and_stays_from_name_only_contacts() {
        let (mut phone, mut laptop) = (alice(), alice());
        let look = BadgeLook { colour: 11, badges: vec![BadgeStyle { badge: "alpha".into(), colour: 3, beside: true }] };
        phone.set_badge_look(&look).unwrap();
        pass(&mut phone, &mut laptop);
        assert_eq!(laptop.badge_look(), look);
        let conversation = laptop.bench_conversation(1).unwrap().conversation;
        let id = conversation.to_text();
        assert_eq!(laptop.shared_profile(&id).1.badge_look, look.encode().unwrap());
        let settings = laptop.conversation_settings(conversation).unwrap();
        laptop.set_conversation_settings(conversation, ConversationSettings { profile: ProfileSharing::NameOnly, ..settings }).unwrap();
        assert_eq!(laptop.shared_profile(&id).1, ProfileExtraContent::default());
        // One of a later version is passed on and sent as it is; one contacts
        // would refuse is not sent.
        let at = laptop.server_now_ms() + 5;
        for (i, (value, sent)) in [(vec![9, 9], vec![9, 9]), (vec![1, 0], Vec::new())].into_iter().enumerate() {
            let entry = Entry { kind: KIND_PROFILE, key: vec![10], changed_ms: at + i as u64, value, unsent: false };
            laptop.take_latest(Extent::Changes, vec![entry]);
            assert_eq!((laptop.sent_badge_look(), laptop.badge_look()), (sent, BadgeLook::default()));
        }
        // What a contact claims shows nothing without a proof.
        laptop.apply_peer_profile(&id, 1, 0, ProfileContent { display_name: "Bob".into(), ..ProfileContent::default() });
        laptop.apply_peer_profile_extra(&id, 2, ProfileExtraContent { badge_look: look.encode().unwrap(), ..ProfileExtraContent::default() });
        assert_eq!(laptop.contact_badge_styles(&id), []);
    }

    #[test]
    fn a_status_of_a_later_version_reads_as_none_and_is_passed_on() {
        let mut c = alice();
        c.set_profile(Profile { status: Some(Status { kind: StatusKind::Idle, text: None, expires_at_ms: None }), ..c.profile() }).unwrap();
        let later = Entry { kind: KIND_PROFILE, key: vec![3], changed_ms: c.server_now_ms() + 1, value: vec![1, 9, 0, 0], unsent: false };
        c.take_latest(Extent::Changes, vec![later.clone()]);
        assert_eq!(c.profile().status, None);
        // Another part changed here leaves it to the devices that read it.
        c.set_profile(Profile { bio: Some("b".into()), ..c.profile() }).unwrap();
        assert!(c.latest_entries(true).unwrap().contains(&later));
        // Saved as it shows, without a status: the user cleared it.
        c.bench_conversation(1).unwrap();
        c.state.ext.profile_due.clear();
        c.set_profile(c.profile()).unwrap();
        assert!(c.latest_entries(true).unwrap().iter().any(|e| e.key == [3] && e.value == [0] && e.changed_ms > later.changed_ms));
        assert_eq!(planned(&c), 1);
        c.state.ext.profile_due.clear();
        c.set_profile(c.profile()).unwrap();
        assert_eq!(planned(&c), 0, "nothing left to clear");
    }

    #[test]
    fn do_not_disturb_of_another_device_pauses_this_one() {
        let (mut phone, mut laptop) = (alice(), alice());
        let status = Some(Status { kind: StatusKind::DoNotDisturb, text: None, expires_at_ms: None });
        phone.set_profile(Profile { status, ..phone.profile() }).unwrap();
        pass(&mut phone, &mut laptop);
        assert!(laptop.state.ext.device_settings.do_not_disturb_until_ms.is_some());
        phone.set_profile(Profile { status: None, ..phone.profile() }).unwrap();
        pass(&mut phone, &mut laptop);
        assert!(laptop.state.ext.device_settings.do_not_disturb_until_ms.is_none());
    }

    #[test]
    fn busy_and_away_reach_the_other_devices() {
        for (number, kind) in [(4, StatusKind::Busy), (5, StatusKind::Away)] {
            let (mut phone, mut laptop) = (alice(), alice());
            let status = Some(Status { kind, text: None, expires_at_ms: None });
            phone.set_profile(Profile { status: status.clone(), ..phone.profile() }).unwrap();
            assert!(phone.latest_entries(true).unwrap().iter().any(|e| e.key == [3] && e.value == [1, number, 0, 0]));
            pass(&mut phone, &mut laptop);
            assert_eq!(laptop.profile().status, status);
        }
    }

    #[test]
    fn badges_are_three_names_at_most() {
        let mut c = alice();
        let names = |list: &[&str]| list.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        for bad in [&["a", "b", "c", "d"][..], &["a", "a"], &["a", "b", "a"], &[""], &["Alpha"], &["a\nb"], &["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]] {
            assert_eq!(c.set_chosen_badges(&names(bad)), Err(CoreError::Invalid), "{bad:?}");
        }
        c.set_chosen_badges(&names(&["alpha", "early-user", "vip"])).unwrap();
        assert_eq!(c.chosen_badges(), ["alpha", "early-user", "vip"]);
        c.set_chosen_badges(&[]).unwrap();
        assert!(c.chosen_badges().is_empty());
    }
}

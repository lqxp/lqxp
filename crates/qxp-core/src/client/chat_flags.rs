//! Chat-list flags of each conversation: pinned, archived, marked unread
//! and the local name of a contact,
//! clearing a conversation's history, and their
//! sync between the user's devices.
//!
//! The flags live in the client state and travel only as a household
//! message ([`SyncMessage::ChatFlags`]): the servers and the contacts
//! never see one. A device takes them only from a message its household
//! group authenticated ([`Client::household_receive`]). Two devices that
//! changed the same conversation keep the later change (the sender's
//! clock, in milliseconds); a change made here is always stamped after
//! the one it replaces, whatever this device's clock says.

use zeroize::Zeroizing;

use super::{Client, ClientState};
use crate::household::group::{DeviceGroup, GroupEvent, HouseholdResult, Roster};
pub use crate::household::sync::{ChatFlags, MAX_NICKNAME_LEN};
use crate::household::sync::{ChatKey, FlagUpdate, SyncMessage, MAX_FLAG_UPDATES};
use crate::mls::Provider;
use crate::model::{Author, ConversationId};
use crate::{kdf, CoreError, Result};
use serde::{Deserialize, Serialize};

/// A change stamped further ahead of this device's clock is not taken:
/// nothing could ever replace it.
const MAX_CLOCK_AHEAD_MS: u64 = 86_400_000;

/// The flags of one conversation as the state keeps them. An entry stays
/// once its flags are back to the defaults: the other devices must learn
/// that too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatFlagsEntry {
    pub conversation: ConversationId,
    pub flags: ChatFlags,
    pub changed_ms: u64,
}

/// The flags of one conversation, for the chat list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ConversationFlags {
    pub conversation: ConversationId,
    pub flags: ChatFlags,
}

impl Client {
    fn flag_key(&self, conversation: ConversationId) -> Option<ChatKey> {
        if self.is_group(conversation) {
            return Some(ChatKey::Group(conversation));
        }
        let id = conversation.to_text();
        self.state.contacts.iter().find(|c| c.id == id).map(|c| ChatKey::Peer(c.peer_ik))
    }

    fn flag_conversation(&self, key: &ChatKey) -> Option<ConversationId> {
        match key {
            ChatKey::Group(c) => self.is_group(*c).then_some(*c),
            ChatKey::Peer(k) => {
                self.state.contacts.iter().find(|c| kdf::ct_eq(&c.peer_ik, k)).and_then(|c| Self::conversation_of(&c.id).ok())
            }
        }
    }

    /// The flags of a conversation (the defaults when none was set).
    /// `NotFound` for an unknown conversation.
    pub fn chat_flags(&self, conversation: ConversationId) -> Result<ChatFlags> {
        self.flag_key(conversation).ok_or(CoreError::NotFound)?;
        Ok(entry(&self.state, conversation).map(|e| e.flags.clone()).unwrap_or_default())
    }

    /// Every conversation whose flags differ from the defaults.
    #[must_use]
    pub fn all_chat_flags(&self) -> Vec<ConversationFlags> {
        let defaults = ChatFlags::default();
        self.state
            .ext
            .chat_flags
            .iter()
            .filter(|e| e.flags != defaults && self.flag_key(e.conversation).is_some())
            .map(|e| ConversationFlags { conversation: e.conversation, flags: e.flags.clone() })
            .collect()
    }

    /// Stores the flags as given. `NotFound` for an unknown conversation;
    /// `Invalid` for a bad nickname ([`ChatFlags::check`]) or a nickname
    /// on a group. Nothing leaves this device before
    /// [`Self::chat_flags_sync`].
    pub fn set_chat_flags(&mut self, conversation: ConversationId, flags: ChatFlags) -> Result<()> {
        let key = self.flag_key(conversation).ok_or(CoreError::NotFound)?;
        flags.check()?;
        if flags.nickname.is_some() && matches!(key, ChatKey::Group(_)) {
            return Err(CoreError::Invalid);
        }
        if self.chat_flags(conversation)? == flags {
            return Ok(());
        }
        let now = self.now();
        // Entries of conversations removed since are dropped here.
        let known: Vec<ConversationId> =
            self.state.ext.chat_flags.iter().map(|e| e.conversation).filter(|c| self.flag_key(*c).is_some()).collect();
        let entries = &mut self.state.ext.chat_flags;
        entries.retain(|e| known.contains(&e.conversation));
        match entries.iter_mut().find(|e| e.conversation == conversation) {
            Some(e) => {
                e.changed_ms = now.max(e.changed_ms.saturating_add(1));
                e.flags = flags;
            }
            None => entries.push(ChatFlagsEntry { conversation, flags, changed_ms: now }),
        }
        self.dirty = true;
        self.household_live.flags_changed = true;
        Ok(())
    }

    /// Marks a conversation read from the chat list: nothing counts as
    /// unread any more and the unread mark goes. No read receipt is
    /// planned (the user did not open the conversation), whatever the
    /// settings say.
    pub fn mark_chat_read(&mut self, conversation: ConversationId) -> Result<()> {
        let mut flags = self.chat_flags(conversation)?;
        let newest = self.messages.conversation(conversation).filter(|m| m.author != Author::Me).filter_map(|m| m.seq).max();
        if let Some(seq) = newest {
            self.note_seen(conversation, seq);
        }
        flags.marked_unread = false;
        self.set_chat_flags(conversation, flags)
    }

    /// Erases the messages of a conversation on this device (its media,
    /// its search index and the history imported for it too); the
    /// conversation and its flags stay. The other side keeps its copy.
    pub fn clear_history(&mut self, conversation: ConversationId) -> Result<()> {
        let key = self.flag_key(conversation).ok_or(CoreError::NotFound)?;
        self.drop_conversation_media(conversation);
        self.messages.remove_conversation(conversation);
        if let ChatKey::Peer(peer) = key {
            self.state.ext.imported_history.retain(|h| h.peer_key != peer);
        }
        self.dirty = true;
        Ok(())
    }

    /// A message of someone else arrived: an archived conversation comes
    /// back to the list, unless it is muted.
    pub(super) fn unarchive_on_message(&mut self, conversation: ConversationId) {
        let Ok(mut flags) = self.chat_flags(conversation) else {
            return;
        };
        let now = self.now();
        let muted = self.conversation_settings(conversation).is_ok_and(|s| s.muted_until_ms.is_some_and(|until| now < until));
        if flags.archived && !muted {
            flags.archived = false;
            // The flags were valid when stored.
            let _ = self.set_chat_flags(conversation, flags);
        }
    }

    /// The flags of every conversation as a household message for the
    /// user's other devices.
    pub fn chat_flags_sync(&self) -> Result<Zeroizing<Vec<u8>>> {
        let updates = self
            .state
            .ext
            .chat_flags
            .iter()
            .filter_map(|e| Some(FlagUpdate { key: self.flag_key(e.conversation)?, flags: e.flags.clone(), changed_ms: e.changed_ms }))
            .take(MAX_FLAG_UPDATES)
            .collect();
        SyncMessage::ChatFlags(updates).encode()
    }

    /// The identity key the user's devices are certified by.
    fn household_key(&self) -> Result<[u8; 32]> {
        match self.household_identity() {
            Some(key) => Ok(key),
            None => self.identity_public(),
        }
    }

    /// Processes one message of the household group and takes the chat
    /// flags it carries. `group` must be this user's household
    /// (`UntrustedKey` otherwise, before anything is read): a message of
    /// a conversation or of another household changes nothing here,
    /// whatever it holds. The group itself refuses a sender that is not
    /// one of its devices.
    pub fn household_receive(&mut self, provider: &Provider, group: &mut DeviceGroup, message: &[u8]) -> HouseholdResult<GroupEvent> {
        let own = self.household_key()?;
        if !matches!(group.roster(), Roster::Household { identity_key } if kdf::ct_eq(&identity_key, &own)) {
            return Err(CoreError::UntrustedKey.into());
        }
        let event = self.process_device_group(provider, group, message)?;
        if let GroupEvent::Application { owner, data, .. } = &event {
            if kdf::ct_eq(owner, &own) {
                if let Ok(SyncMessage::ChatFlags(updates)) = SyncMessage::decode(data) {
                    self.take_chat_flags(updates);
                }
            }
        }
        Ok(event)
    }

    /// Keeps, per conversation, the later of our change and the one
    /// received; a tie goes to [`ChatFlags::rank`], the same on every
    /// device. Returns how many changed.
    pub(super) fn take_chat_flags(&mut self, updates: Vec<FlagUpdate>) -> usize {
        let latest = self.now().saturating_add(MAX_CLOCK_AHEAD_MS);
        let mut taken = 0;
        for u in updates {
            // flags of a conversation this device has not joined
            // yet are dropped; the next sync after it joins brings them.
            let Some(conversation) = self.flag_conversation(&u.key) else {
                continue;
            };
            if u.changed_ms > latest || (u.flags.nickname.is_some() && matches!(u.key, ChatKey::Group(_))) {
                continue;
            }
            let entries = &mut self.state.ext.chat_flags;
            match entries.iter_mut().find(|e| e.conversation == conversation) {
                Some(e) if (u.changed_ms, u.flags.rank()) <= (e.changed_ms, e.flags.rank()) => continue,
                Some(e) => (e.flags, e.changed_ms) = (u.flags, u.changed_ms),
                None => entries.push(ChatFlagsEntry { conversation, flags: u.flags, changed_ms: u.changed_ms }),
            }
            taken += 1;
        }
        self.dirty |= taken > 0;
        taken
    }
}

fn entry(state: &ClientState, conversation: ConversationId) -> Option<&ChatFlagsEntry> {
    state.ext.chat_flags.iter().find(|e| e.conversation == conversation)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::cell::Cell;
    use std::rc::Rc;

    use async_trait::async_trait;
    use futures::future::LocalBoxFuture;

    use super::*;
    use crate::client::state::DepositKind;
    use crate::client::{ClientConfig, Platform, Socket};
    use crate::household::cert::{member_credential, DeviceConvCert, DeviceRole};
    use crate::household::group::{validate_key_package, DeviceLeaf, HouseholdError, LeafKey};
    use crate::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
    use crate::client::state::MessageStatus;
    use crate::backup::BackupContact;
    use crate::household::sync::latest::{Entry, Extent, LatestList, KIND_CHECK};
    use crate::household::sync::Transfer;
    use crate::model::{ClientEvent, ConversationSettings, DeviceSettings, MessageId, NotSent, Seq, Settings};
    use crate::sig::IdentityKey;

    const P2: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/p2");
    const T0: u64 = 1_761_264_000_000;

    /// No network, and a clock the test moves.
    struct Clock(Rc<Cell<u64>>);

    #[async_trait(?Send)]
    impl Platform for Clock {
        async fn connect(&self, _url: &str) -> Result<Box<dyn Socket>> {
            Err(CoreError::Network("offline"))
        }
        async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
            Err(CoreError::Network("offline"))
        }
        fn now_ms(&self) -> u64 {
            self.0.get()
        }
        fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    fn p2(name: &str) -> Vec<u8> {
        std::fs::read(std::path::Path::new(P2).join(name)).unwrap()
    }

    fn load(blob: &[u8]) -> (Client, Rc<Cell<u64>>) {
        let config: ClientConfig = serde_json::from_slice(&p2("client-config.json")).unwrap();
        let config = ClientConfig { witnesses: vec![config.checkpoint_key.clone()], witness_threshold: 1, ..config };
        let clock = Rc::new(Cell::new(T0));
        (Client::new(config, Box::new(Clock(clock.clone())), Some(blob)).unwrap(), clock)
    }

    /// One device of Alice with her conversation with Bob and its
    /// messages.
    fn alice() -> (Client, Rc<Cell<u64>>, ConversationId) {
        let (mut client, clock) = load(&p2("alice.state"));
        client.import_message_store(&p2("alice.messages")).unwrap();
        let conversation = ConversationId::from_text(&client.state.contacts[0].id).unwrap();
        (client, clock, conversation)
    }

    fn flags(pinned: bool, archived: bool, marked_unread: bool, nickname: Option<&str>) -> ChatFlags {
        ChatFlags { pinned, archived, marked_unread, nickname: nickname.map(str::to_owned) }
    }

    /// One device's seat in a group.
    struct Seat {
        provider: Provider,
        leaf: DeviceLeaf,
        group: DeviceGroup,
    }

    impl Seat {
        fn send(&mut self, data: &[u8]) -> Vec<u8> {
            self.group.encrypt(&self.provider, &self.leaf, data).unwrap()
        }
    }

    fn household_leaf(ik: &IdentityKey, role: u8, today: u32) -> DeviceLeaf {
        let key = LeafKey::generate().unwrap();
        let cert = DeviceCertificate::issue(ik, kdf::random().unwrap(), key.public(), role, today, 1).unwrap();
        key.certify(credential_identity(&ik.public(), &cert))
    }

    /// Two seats of one group: the first creates it and adds the second.
    fn pair(roster: Roster, group_id: [u8; 32], first: DeviceLeaf, second: DeviceLeaf, today: u32) -> (Seat, Seat) {
        let (pa, pb) = (Provider::default(), Provider::default());
        let mut group = DeviceGroup::create(&pa, &first, roster, group_id).unwrap();
        let kp = validate_key_package(&pa, &second.key_package_for(&pb, roster).unwrap(), roster, &group_id, today).unwrap().0;
        let (_, welcome) = group.add(&pa, &first, &[kp]).unwrap();
        group.merge_pending(&pa).unwrap();
        let joined = DeviceGroup::join(&pb, &welcome, roster, today).unwrap();
        (Seat { provider: pa, leaf: first, group }, Seat { provider: pb, leaf: second, group: joined })
    }

    /// The household group of `ik` with two devices.
    fn household(ik: &IdentityKey, today: u32) -> (Seat, Seat) {
        let roster = Roster::Household { identity_key: ik.public() };
        pair(roster, kdf::random().unwrap(), household_leaf(ik, ROLE_AUTHORITY, today), household_leaf(ik, ROLE_ORDINARY, today), today)
    }

    fn alices_household(alice: &Client) -> (Seat, Seat) {
        let today = alice.today();
        alice.with_identity_key(|ik| household(ik, today)).unwrap()
    }

    #[test]
    fn flags_are_kept_across_a_restart_in_a_pinned_format() {
        let (mut alice, _, conversation) = alice();
        assert_eq!(alice.chat_flags(conversation).unwrap(), ChatFlags::default());
        assert!(alice.all_chat_flags().is_empty());
        assert_eq!(serde_json::to_value(ChatFlags::default()).unwrap(), serde_json::json!({ "pinned": false, "archived": false, "markedUnread": false }));

        let set = flags(true, true, false, Some("Bobby"));
        alice.set_chat_flags(conversation, set.clone()).unwrap();
        // What the state blob holds for them, as first written.
        assert_eq!(
            serde_json::to_value(&alice.state.ext.chat_flags).unwrap(),
            serde_json::json!([{
                "conversation": conversation.to_text(),
                "flags": { "pinned": true, "archived": true, "markedUnread": false, "nickname": "Bobby" },
                "changed_ms": T0,
            }])
        );
        let (again, _) = load(&alice.export_state().unwrap());
        assert_eq!(again.chat_flags(conversation).unwrap(), set);
        assert_eq!(again.all_chat_flags(), [ConversationFlags { conversation, flags: set }]);
        assert_eq!(again.state.ext.chat_flags, alice.state.ext.chat_flags);

        // A state written before the flags existed has none.
        assert!(load(&p2("alice.state")).0.state.ext.chat_flags.is_empty());
        // An entry written by this version reads back; an unknown field
        // of a later one is not an error.
        let old: Vec<ChatFlagsEntry> =
            serde_json::from_str(&format!(r#"[{{"conversation":"{}","flags":{{"pinned":true,"later":1}},"changed_ms":7}}]"#, conversation.to_text()))
                .unwrap();
        assert_eq!(old, [ChatFlagsEntry { conversation, flags: flags(true, false, false, None), changed_ms: 7 }]);
    }

    #[test]
    fn bad_flags_and_unknown_conversations_are_refused_and_change_nothing() {
        let (mut alice, _, conversation) = alice();
        let stranger = ConversationId::from_bytes([0xee; 16]);
        assert!(matches!(alice.chat_flags(stranger), Err(CoreError::NotFound)));
        assert!(matches!(alice.set_chat_flags(stranger, flags(true, false, false, None)), Err(CoreError::NotFound)));
        assert!(matches!(alice.mark_chat_read(stranger), Err(CoreError::NotFound)));
        assert!(matches!(alice.clear_history(stranger), Err(CoreError::NotFound)));
        let long = "n".repeat(MAX_NICKNAME_LEN + 1);
        for bad in ["", " Bob", "Bob ", "Bo\nb", "Bo\u{0}b", "\u{1b}[31m", long.as_str()] {
            assert!(matches!(alice.set_chat_flags(conversation, flags(false, false, false, Some(bad))), Err(CoreError::Invalid)), "{bad:?}");
        }
        assert!(alice.state.ext.chat_flags.is_empty());
        alice.set_chat_flags(conversation, flags(false, false, false, Some(&"é".repeat(MAX_NICKNAME_LEN / 2)))).unwrap();

        // A removed contact takes its flags with it.
        alice.remove_contact(&conversation.to_text()).unwrap();
        assert!(alice.all_chat_flags().is_empty());
        assert!(alice.chat_flags_sync().unwrap().len() == 4, "no update for a conversation that is gone");
    }

    #[test]
    fn the_household_message_has_a_pinned_encoding_and_a_strict_decoder() {
        let updates = vec![
            FlagUpdate { key: ChatKey::Peer([0xaa; 32]), flags: flags(true, false, true, Some("Bo")), changed_ms: 0x0102 },
            FlagUpdate { key: ChatKey::Group(ConversationId::from_bytes([0xbb; 16])), flags: flags(false, true, false, None), changed_ms: 1 },
        ];
        let bytes = SyncMessage::ChatFlags(updates.clone()).encode().unwrap();
        let mut expected = vec![1, 34, 0, 2, 0];
        expected.extend([0xaa; 32]);
        expected.extend([5, 0, 0, 0, 0, 0, 0, 1, 2, 2, b'B', b'o', 1]);
        expected.extend([0xbb; 16]);
        expected.extend([2, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        assert_eq!(*bytes, expected);
        assert!(matches!(SyncMessage::decode(&bytes).unwrap(), SyncMessage::ChatFlags(u) if u == updates));

        let refused = |bytes: &[u8], what: &str| assert!(matches!(SyncMessage::decode(bytes), Err(CoreError::Invalid)), "{what}");
        let with = |at: usize, value: u8| {
            let mut b = expected.clone();
            b[at] = value;
            b
        };
        refused(&expected[..expected.len() - 1], "truncated");
        refused(&[expected.as_slice(), &[0]].concat(), "left over");
        refused(&with(3, 3), "count above the updates");
        refused(&with(3, 1), "count below the updates");
        refused(&with(4, 2), "unknown kind");
        refused(&with(37, 8), "unknown bit");
        refused(&with(46, 3), "nickname longer than the message");
        refused(&with(47, 0xff), "not UTF-8");
        refused(&with(47, b' '), "padded nickname");
        refused(&with(48, 0x07), "control character");
        // A nickname over the bound, in a message long enough to hold it.
        let long = flags(false, false, false, Some(&"n".repeat(MAX_NICKNAME_LEN + 1)));
        let long = FlagUpdate { key: ChatKey::Peer([1; 32]), flags: long, changed_ms: 1 };
        assert!(matches!(SyncMessage::ChatFlags(vec![long]).encode(), Err(CoreError::Invalid)));
        let mut oversized = vec![1, 34, 0, 1, 0];
        oversized.extend([1; 32]);
        oversized.extend([0, 0, 0, 0, 0, 0, 0, 0, 1, 65]);
        oversized.extend([b'n'; 65]);
        refused(&oversized, "nickname over the bound");
        let many = vec![FlagUpdate { key: ChatKey::Peer([1; 32]), flags: ChatFlags::default(), changed_ms: 1 }; MAX_FLAG_UPDATES + 1];
        assert!(matches!(SyncMessage::ChatFlags(many).encode(), Err(CoreError::Invalid)));
    }

    #[test]
    fn a_second_household_device_takes_the_flags_and_the_later_change_wins() {
        let (mut phone, phone_clock, conversation) = alice();
        let (mut laptop, laptop_clock, _) = alice();
        let (mut seat_phone, mut seat_laptop) = alices_household(&phone);

        phone.set_chat_flags(conversation, flags(true, false, true, Some("Bobby"))).unwrap();
        let message = seat_phone.send(&phone.chat_flags_sync().unwrap());
        let event = laptop.household_receive(&seat_laptop.provider, &mut seat_laptop.group, &message).unwrap();
        assert!(matches!(event, GroupEvent::Application { .. }));
        assert_eq!(laptop.chat_flags(conversation).unwrap(), flags(true, false, true, Some("Bobby")));
        // Kept across a restart of the device that received them.
        assert_eq!(load(&laptop.export_state().unwrap()).0.chat_flags(conversation).unwrap(), flags(true, false, true, Some("Bobby")));

        // The laptop changes them later; the phone's older state, sent
        // again, does not come back.
        laptop_clock.set(T0 + 5_000);
        laptop.set_chat_flags(conversation, flags(false, true, false, None)).unwrap();
        let stale = seat_phone.send(&phone.chat_flags_sync().unwrap());
        laptop.household_receive(&seat_laptop.provider, &mut seat_laptop.group, &stale).unwrap();
        assert_eq!(laptop.chat_flags(conversation).unwrap(), flags(false, true, false, None));
        // And the phone takes the laptop's.
        let newer = seat_laptop.send(&laptop.chat_flags_sync().unwrap());
        phone.household_receive(&seat_phone.provider, &mut seat_phone.group, &newer).unwrap();
        assert_eq!(phone.chat_flags(conversation).unwrap(), flags(false, true, false, None));
        assert_eq!(phone.state.ext.chat_flags, laptop.state.ext.chat_flags);

        // A change made here replaces the one received even when this
        // device's clock is behind the other's.
        assert_eq!(phone_clock.get(), T0);
        phone.set_chat_flags(conversation, flags(true, true, false, None)).unwrap();
        assert_eq!(phone.state.ext.chat_flags[0].changed_ms, T0 + 5_001);
        let message = seat_phone.send(&phone.chat_flags_sync().unwrap());
        laptop.household_receive(&seat_laptop.provider, &mut seat_laptop.group, &message).unwrap();
        assert_eq!(laptop.chat_flags(conversation).unwrap(), flags(true, true, false, None));

        // Two changes in the same millisecond: both devices keep the same one.
        let (mut one, _, _) = alice();
        let (mut two, _, _) = alice();
        one.set_chat_flags(conversation, flags(true, false, false, None)).unwrap();
        two.set_chat_flags(conversation, flags(false, true, false, None)).unwrap();
        let (from_one, from_two) = (seat_phone.send(&one.chat_flags_sync().unwrap()), seat_laptop.send(&two.chat_flags_sync().unwrap()));
        two.household_receive(&seat_laptop.provider, &mut seat_laptop.group, &from_one).unwrap();
        one.household_receive(&seat_phone.provider, &mut seat_phone.group, &from_two).unwrap();
        assert_eq!(one.chat_flags(conversation).unwrap(), two.chat_flags(conversation).unwrap());
        assert_eq!(one.chat_flags(conversation).unwrap(), flags(false, true, false, None));
    }

    #[test]
    fn flags_from_a_contact_or_from_outside_the_household_are_refused() {
        let (mut alice, _, conversation) = alice();
        let today = alice.today();
        let (mut own_phone, mut own_laptop) = alices_household(&alice);
        let peer_key = alice.state.contacts[0].peer_ik;
        let update = FlagUpdate { key: ChatKey::Peer(peer_key), flags: flags(true, true, true, Some("owned")), changed_ms: T0 };
        let payload = SyncMessage::ChatFlags(vec![update.clone()]).encode().unwrap();

        // From a contact: the same bytes as an application message of a
        // conversation both are in.
        let (ck_a, ck_b) = (IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap());
        let group_id: [u8; 32] = kdf::random().unwrap();
        let conv_leaf = |ck: &IdentityKey| {
            let key = LeafKey::generate().unwrap();
            let cert = DeviceConvCert::issue(ck, group_id, key.public(), DeviceRole::Authority, today).unwrap();
            key.certify(member_credential(&ck.public(), &cert))
        };
        let (mut ours, mut bob) = pair(Roster::OneToOne, group_id, conv_leaf(&ck_a), conv_leaf(&ck_b), today);
        let message = bob.send(&payload);
        let refused = alice.household_receive(&ours.provider, &mut ours.group, &message);
        assert!(matches!(refused, Err(HouseholdError::Core(CoreError::UntrustedKey))), "{refused:?}");

        // From another household: its own group, then its message handed
        // to ours.
        let mallory = IdentityKey::generate().unwrap();
        let (mut hers, mut hers_too) = household(&mallory, today);
        let message = hers.send(&payload);
        let refused = alice.household_receive(&hers_too.provider, &mut hers_too.group, &message);
        assert!(matches!(refused, Err(HouseholdError::Core(CoreError::UntrustedKey))), "{refused:?}");
        assert!(alice.household_receive(&own_laptop.provider, &mut own_laptop.group, &message).is_err());

        // A group that claims our identity key with leaves another key
        // certified cannot be built.
        let roster = Roster::Household { identity_key: alice.identity_public().unwrap() };
        let forged = Provider::default();
        let leaf = household_leaf(&mallory, ROLE_AUTHORITY, today);
        if let Ok(mut group) = DeviceGroup::create(&forged, &leaf, roster, kdf::random().unwrap()) {
            let other = household_leaf(&mallory, ROLE_ORDINARY, today);
            let pb = Provider::default();
            assert!(validate_key_package(&forged, &other.key_package_for(&pb, roster).unwrap(), roster, &group.id(), today).is_err());
            let message = group.encrypt(&forged, &leaf, &payload).unwrap();
            assert!(alice.household_receive(&own_laptop.provider, &mut own_laptop.group, &message).is_err());
        }
        assert!(alice.state.ext.chat_flags.is_empty(), "nothing was taken");
        assert_eq!(alice.chat_flags(conversation).unwrap(), ChatFlags::default());

        // From our household, but hostile all the same: a change stamped
        // far ahead (nothing could replace it), a nickname on a group id,
        // a conversation this device does not have.
        let ahead = FlagUpdate { changed_ms: T0 + MAX_CLOCK_AHEAD_MS + 1, ..update.clone() };
        let unknown = FlagUpdate { key: ChatKey::Peer([9; 32]), ..update.clone() };
        let group = FlagUpdate { key: ChatKey::Group(ConversationId::from_bytes([9; 16])), ..update.clone() };
        let message = own_phone.send(&SyncMessage::ChatFlags(vec![ahead, unknown, group]).encode().unwrap());
        alice.household_receive(&own_laptop.provider, &mut own_laptop.group, &message).unwrap();
        assert!(alice.state.ext.chat_flags.is_empty());
        // Bytes that are no sync message are given back untouched.
        let message = own_phone.send(b"\x01\x22\xff");
        assert!(matches!(alice.household_receive(&own_laptop.provider, &mut own_laptop.group, &message).unwrap(), GroupEvent::Application { .. }));
        assert!(alice.state.ext.chat_flags.is_empty());
        // The same update, from our household, is taken.
        let message = own_phone.send(&payload);
        alice.household_receive(&own_laptop.provider, &mut own_laptop.group, &message).unwrap();
        assert_eq!(alice.chat_flags(conversation).unwrap(), update.flags);
    }

    #[test]
    fn marking_read_from_the_list_plans_no_receipt() {
        let (mut alice, _, conversation) = alice();
        alice.set_settings(Settings { read_receipts: true, ..alice.settings() });
        alice.state.ext.seen.push((conversation, Seq(0)));
        assert!(alice.unread_count(conversation).unwrap() > 0);
        alice.set_chat_flags(conversation, flags(false, false, true, None)).unwrap();

        alice.mark_chat_read(conversation).unwrap();
        assert_eq!(alice.unread_count(conversation).unwrap(), 0);
        assert!(!alice.chat_flags(conversation).unwrap().marked_unread);
        assert!(alice.state.ext.receipts.iter().all(|r| r.due.is_none()), "no read receipt waits");
        assert!(alice.state.pending.is_empty() && alice.state.ext.held.len() == 1, "nothing new to send");
    }

    #[test]
    fn placing_the_read_position_plans_no_receipt() {
        let (mut alice, _, conversation) = alice();
        alice.set_settings(Settings { read_receipts: true, ..alice.settings() });
        alice.state.ext.seen.push((conversation, Seq(0)));
        let (theirs, ours): (Vec<_>, Vec<_>) = alice.messages(&conversation.to_text()).into_iter().partition(|m| !m.from_me());
        let newest = theirs.iter().max_by_key(|m| m.seq).unwrap().id;

        alice.place_read_position(conversation, newest).unwrap();
        assert_eq!(alice.unread_count(conversation).unwrap(), 0);
        assert!(alice.state.ext.receipts.iter().all(|r| r.due.is_none()), "no read receipt waits");
        assert_eq!(alice.place_read_position(conversation, ours[0].id), Err(CoreError::Invalid));
    }

    /// A deposit of `msg_id` queued in the conversation.
    fn queue(client: &mut Client, conversation: ConversationId, n: u8, msg_id: [u8; 16]) -> [u8; 16] {
        use crate::client::state::{PendingDeposit, SealRef};
        let group_id = client.state.contacts.iter().find(|c| c.id == conversation.to_text()).unwrap().group_id.clone();
        client.state.pending.push(PendingDeposit {
            id: [n; 16],
            label: [n; 32],
            envelope: vec![n],
            generation_id: [n; 32],
            token: vec![n],
            kind: DepositKind::Message { msg_id },
            created_ms: T0,
            acked_seq: None,
            sends: 0,
            seal: SealRef::Group { group_id, epoch: 1 },
            payload: vec![n],
        });
        [n; 16]
    }

    /// Receipts wait unencrypted, so refusing them drops every one: the
    /// read ones of all chats when read receipts are turned off (delivery
    /// is always told), both kinds of a contact who is blocked.
    #[test]
    fn refusing_receipts_drops_every_one_that_waits() {
        use crate::client::state::{DueReceipt, ReceiptState};
        let (mut alice, _, conversation) = alice();
        alice.set_settings(Settings { read_receipts: true, ..alice.settings() });
        let other = ConversationId::from_bytes([9; 16]);
        let wait = Some(DueReceipt { up_to: crate::model::MessageId::from_bytes([1; 16]), seq: Seq(1), at_ms: T0 });
        alice.state.ext.receipts = [conversation, other]
            .map(|c| {
                let mut entry = ReceiptState::new(c);
                (entry.due, entry.delivered_due) = (wait, wait);
                entry
            })
            .to_vec();
        let waiting = |c: &Client| c.state.ext.receipts.iter().map(|r| (r.due.is_some(), r.delivered_due.is_some())).collect::<Vec<_>>();
        alice.set_settings(Settings { read_receipts: false, ..alice.settings() });
        assert_eq!(waiting(&alice), [(false, true), (false, true)]);
        alice.state.ext.receipts[0].due = wait;
        alice.block(&conversation.to_text()).unwrap();
        assert_eq!(waiting(&alice), [(false, false), (false, true)]);
        assert!(alice.state.pending.is_empty(), "none was encrypted");
    }

    #[test]
    fn a_held_receipt_does_not_wake_the_maintenance() {
        let (mut alice, _, conversation) = alice();
        alice.set_deposits_linked(true);
        let idle = alice.next_maintenance_at();
        let id = queue(&mut alice, conversation, 1, [0x77; 16]);
        assert!(alice.next_maintenance_at() < idle || idle <= Some(T0), "a message is due now");
        alice.state.pending[0].kind = DepositKind::Receipt { conversation };
        assert!(alice.holds_receipt(id));
        assert_eq!(alice.next_maintenance_at(), idle);
        alice.set_deposits_linked(false);
        assert!(!alice.holds_receipt(id));

        // The conversation goes, and the receipt with it.
        alice.forget_receipts(conversation);
        assert!(alice.state.pending.is_empty());
    }

    #[test]
    fn a_new_message_brings_an_archived_chat_back_unless_it_is_muted() {
        let (mut alice, clock, conversation) = alice();
        let theirs = alice.messages(&conversation.to_text()).into_iter().find(|m| !m.from_me()).unwrap();
        let archived = flags(true, true, false, None);

        alice.set_chat_flags(conversation, archived.clone()).unwrap();
        alice.set_conversation_settings(conversation, ConversationSettings { muted_until_ms: Some(T0 + 60_000), ..ConversationSettings::default() }).unwrap();
        alice.on_new_message(&theirs);
        assert_eq!(alice.chat_flags(conversation).unwrap(), archived, "muted: stays archived");

        clock.set(T0 + 60_000);
        alice.on_new_message(&theirs);
        assert_eq!(alice.chat_flags(conversation).unwrap(), flags(true, false, false, None), "the mute ended");
    }

    #[test]
    fn a_message_behind_the_position_seen_here_still_notifies() {
        let (mut alice, _, conversation) = alice();
        let theirs = alice.messages(&conversation.to_text()).into_iter().find(|m| !m.from_me()).unwrap();
        alice.set_device_settings(DeviceSettings { notifications_enabled: true, ..DeviceSettings::default() }).unwrap();
        // Newer messages were read before this one's proof came.
        alice.state.ext.seen.push((conversation, Seq(theirs.seq.unwrap().0 + 1)));
        alice.take_events();
        alice.on_new_message(&theirs);
        assert!(alice.take_events().iter().any(|e| matches!(e, ClientEvent::Notification { .. })));
    }

    #[test]
    fn clearing_the_history_keeps_the_conversation_and_its_flags() {
        let (mut alice, _, conversation) = alice();
        let contact = conversation.to_text();
        alice.state.ext.seen.push((conversation, Seq(0)));
        alice.set_chat_flags(conversation, flags(true, false, false, Some("Bobby"))).unwrap();
        assert!(!alice.messages(&contact).is_empty());

        alice.clear_history(conversation).unwrap();
        assert!(alice.messages(&contact).is_empty());
        assert_eq!(alice.unread_count(conversation).unwrap(), 0);
        assert_eq!(alice.state.contacts.len(), 1);
        assert_eq!(alice.chat_flags(conversation).unwrap(), flags(true, false, false, Some("Bobby")));
        let (again, _) = load(&alice.export_state().unwrap());
        assert_eq!(again.state.contacts.len(), 1);
    }

    /// The messages of the 1:1 with bob a new device would get.
    fn transferred(alice: &Client) -> Vec<MessageId> {
        alice.transfer_content("phone").unwrap().history.iter().flat_map(|h| &h.messages).map(|m| m.id).collect()
    }

    /// On the other device nothing could send it: it would wait for ever.
    #[test]
    fn a_waiting_message_is_left_out_of_a_transfer() {
        let (alice, _, conversation) = alice();
        let all = alice.messages(&conversation.to_text());
        let waiting = all.iter().find(|m| m.status == MessageStatus::Pending).expect("one waits").id;
        let there = transferred(&alice);
        assert!(!there.is_empty() && !there.contains(&waiting));
    }

    #[test]
    fn a_message_marked_not_sent_is_left_out_of_a_transfer() {
        let (mut alice, _, conversation) = alice();
        let lost = alice.messages(&conversation.to_text()).iter().find(|m| m.from_me() && m.status != MessageStatus::Pending).expect("one sent").id;
        assert!(transferred(&alice).contains(&lost));
        let entry = serde_json::json!({ "not_sent": [{ "conversation": conversation, "message": lost, "what": "message" }] });
        alice.state.ext.not_sent = serde_json::from_value::<crate::client::state::StateExt>(entry).unwrap().not_sent;
        assert!(!transferred(&alice).contains(&lost));
    }

    const HOUR: u64 = 3_600_000;

    /// Offline, with sleeps that return at once: nothing ever waits.
    fn now<T>(work: impl std::future::Future<Output = T>) -> T {
        match std::pin::pin!(work).poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
            std::task::Poll::Ready(done) => done,
            std::task::Poll::Pending => panic!("waits"),
        }
    }

    /// Alice verified Bob; the fixture's own waiting message is set aside.
    fn verified() -> (Client, Rc<Cell<u64>>, ConversationId, crate::model::ContactKeyId) {
        let (mut alice, clock, conversation) = alice();
        alice.state.ext.held.clear();
        alice.state.pending.clear();
        // What is sent waits in the queue, without asking the network.
        alice.log_synced_ms = T0;
        alice.config.send_delay_ms = Some((600_000, 600_000));
        // The state is older than the sides, without which nothing is named.
        alice.kt_track_restored(&conversation.to_text(), &[1; 32], crate::translog::KtRole::Inviter, Vec::new(), Vec::new()).unwrap();
        let key = alice.safety(&conversation.to_text()).unwrap().key;
        alice.set_verified(&conversation.to_text(), Some(&key)).unwrap();
        (alice, clock, conversation, key)
    }

    /// What a device set up from this one knows, before it joins.
    fn set_up_from(alice: &Client) -> Client {
        let transfer = Transfer::decode(&alice.transfer_content("phone").unwrap().encode().unwrap()).unwrap();
        let (mut fresh, _) = load(&p2("alice.state"));
        fresh.state.contacts.clear();
        fresh.state.ext.key_approvals = Some(Vec::new());
        fresh.state.ext.key_changed.clear();
        fresh.state.ext.latest = Default::default();
        let contacts: Vec<BackupContact> = transfer.contacts.iter().map(BackupContact::from).collect();
        fresh.take_address_book(&contacts, &transfer.blocked);
        fresh.take_latest_list(Extent::Changes, &transfer.latest);
        fresh
    }

    /// Joins `like` as `rejoin_answered` and `household_join` do.
    fn join(fresh: &mut Client, like: &crate::client::state::Contact) -> String {
        let mut brought = like.clone();
        brought.id = ConversationId::from_bytes([7; 16]).to_text();
        brought.verified = false;
        fresh.approve_brought_key(&brought.id, &brought.peer_ik, 1);
        fresh.state.contacts.push(brought.clone());
        brought.id
    }

    /// A contact whose check failed is brought back held.
    #[test]
    fn a_failed_check_still_holds_on_a_device_set_up_later() {
        let (mut alice, _, conversation, key) = verified();
        let contact = conversation.to_text();
        alice.check_failed(&contact, &key).unwrap();
        assert!(alice.unconfirmed_key(&contact).is_some() && alice.last_check_failed(&contact), "held here");
        // The user went on all the same: another device asks again.
        alice.confirm_key(&contact, &key).unwrap();
        let mut fresh = set_up_from(&alice);
        let there = join(&mut fresh, &alice.state.contacts[0]);
        assert!(fresh.unconfirmed_key(&there).is_some(), "the hold is gone");
        assert!(fresh.last_check_failed(&there) && fresh.key_changed(&there));

        // The backup carries the same record.
        let checks = |entries: Vec<Entry>| entries.into_iter().filter(|e| e.kind == KIND_CHECK).map(|e| (e.kind, e.key.clone(), e.value.clone())).collect::<Vec<_>>();
        assert_eq!(checks(alice.backup_content().unwrap().latest.entries().unwrap()), [(KIND_CHECK, key.as_bytes().to_vec(), vec![1])]);

        // A check that succeeds later travels too.
        alice.set_verified(&contact, Some(&key)).unwrap();
        let mut fresh = set_up_from(&alice);
        let there = join(&mut fresh, &alice.state.contacts[0]);
        assert_eq!(fresh.unconfirmed_key(&there), None);
        assert!(!fresh.last_check_failed(&there));
    }

    #[test]
    fn a_failed_check_brought_by_another_device_holds_a_contact_already_here() {
        let (mut alice, _, conversation, key) = verified();
        let contact = conversation.to_text();
        let failed = |value: u8, changed_ms: u64| Entry { kind: KIND_CHECK, key: key.as_bytes().to_vec(), changed_ms, value: vec![value], unsent: false };
        // Older than the check made here.
        alice.take_latest(Extent::Changes, vec![failed(1, T0 - HOUR)]);
        assert_eq!((alice.unconfirmed_key(&contact), alice.state.contacts[0].verified), (None, true));
        // Its clock was days ahead: never refused for that. And a result
        // this version does not know counts as a failure.
        for value in [1, 2] {
            let (mut alice, _, _, _) = verified();
            alice.state.ext.latest = Default::default();
            alice.take_latest(Extent::Changes, vec![failed(value, T0 + 100 * HOUR)]);
            assert!(alice.unconfirmed_key(&contact).is_some(), "{value}");
            assert!(!alice.state.contacts[0].verified && alice.key_changed(&contact));
        }
        // A success lifts nothing.
        alice.check_failed(&contact, &key).unwrap();
        alice.take_latest(Extent::Changes, vec![failed(0, T0 + HOUR)]);
        assert!(alice.unconfirmed_key(&contact).is_some());
    }

    #[test]
    fn a_failed_check_of_a_clock_ahead_wins_over_the_success_it_replaced() {
        let (mut alice, _, conversation, key) = verified();
        let check = |value: u8, changed_ms: u64| Entry { kind: KIND_CHECK, key: key.as_bytes().to_vec(), changed_ms, value: vec![value], unsent: false };
        alice.state.ext.latest = Default::default();
        alice.take_latest(Extent::Changes, vec![check(0, T0 + 3 * HOUR)]);
        alice.take_latest(Extent::Changes, vec![check(1, T0 + 3 * HOUR + 1)]);
        assert!(alice.unconfirmed_key(&conversation.to_text()).is_some());
    }

    /// The user went on here after a first failure: a second one, made on
    /// another device, holds again. The same one brought twice does not.
    #[test]
    fn a_second_failure_made_elsewhere_holds_again() {
        let (mut alice, _, conversation, key) = verified();
        let contact = conversation.to_text();
        let failed = |changed_ms: u64| Entry { kind: KIND_CHECK, key: key.as_bytes().to_vec(), changed_ms, value: vec![1], unsent: false };
        for at in [T0 + HOUR, T0 + 2 * HOUR] {
            alice.take_latest(Extent::Changes, vec![failed(at)]);
            assert!(alice.unconfirmed_key(&contact).is_some(), "{at}");
            alice.confirm_key(&contact, &key).unwrap();
            alice.take_latest(Extent::Changes, vec![failed(at)]);
            assert_eq!(alice.unconfirmed_key(&contact), None, "asked twice about one failure");
        }
    }

    /// Joined before the history that says whether the last check failed:
    /// nothing leaves until it came, then only a failure still holds.
    #[test]
    fn a_contact_joined_before_the_history_waits_for_it() {
        for fails in [false, true] {
            let (mut alice, _, conversation, key) = verified();
            if fails {
                alice.check_failed(&conversation.to_text(), &key).unwrap();
            }
            let transfer = Transfer::decode(&alice.transfer_content("phone").unwrap().encode().unwrap()).unwrap();
            let mut fresh = set_up_from(&alice);
            fresh.state.ext.latest = Default::default();
            fresh.state.ext.restored_contacts.clear();
            fresh.state.ext.history_wanted = true;
            let there = join(&mut fresh, &alice.state.contacts[0]);
            fresh.kt_track_restored(&there, &[1; 32], crate::translog::KtRole::Inviter, Vec::new(), vec![alice.state.contacts[0].peer_ik]).unwrap();
            assert!(fresh.unconfirmed_key(&there).is_some(), "sends before it knows");
            fresh.take_latest_list(Extent::Changes, &transfer.latest);
            fresh.state.ext.history_wanted = false;
            fresh.judge_brought_keys();
            assert_eq!((fresh.unconfirmed_key(&there).is_some(), fresh.last_check_failed(&there)), (fails, fails));
        }
    }

    #[test]
    fn a_list_that_does_not_read_is_said() {
        let (mut alice, _, _) = alice();
        let bad: LatestList = serde_json::from_value(serde_json::json!([0, 1, 5])).unwrap();
        alice.last_error = None;
        alice.take_latest_list(Extent::Changes, &bad);
        assert!(alice.last_error.is_some() && alice.drops.items_dropped == 1);
        alice.last_error = None;
        alice.take_latest_list(Extent::Changes, &LatestList::default());
        assert_eq!(alice.last_error, None, "an empty one is not a bad one");
    }

    #[test]
    fn a_check_is_of_one_key_only() {
        let (mut alice, _, conversation, old) = verified();
        let contact = conversation.to_text();
        alice.state.contacts[0].peer_ik = [9; 32];
        let mut fresh = set_up_from(&alice);
        let there = join(&mut fresh, &alice.state.contacts[0]);
        assert!(!fresh.last_check_failed(&there), "no check of the new key yet");
        // One that ends after the key changed changes nothing.
        assert!(alice.check_failed(&contact, &old).is_err());
        assert!(!alice.last_check_failed(&contact) && !alice.key_failed(old.as_bytes()));
        alice.check_failed(&contact, &alice.safety(&contact).unwrap().key).unwrap();
        assert!(alice.last_check_failed(&contact) && !alice.key_failed(old.as_bytes()));
    }

    #[test]
    fn an_entry_of_a_later_kind_goes_through_a_restart_a_transfer_and_a_backup() {
        let (mut alice, _, _) = alice();
        alice.state.ext.latest.set(77, b"a key", b"of a later version".to_vec(), T0).unwrap();
        let kept = |entries: &[Entry]| entries.iter().any(|e| (e.kind, &e.key[..], &e.value[..]) == (77, b"a key", b"of a later version"));
        let (again, _) = load(&alice.export_state().unwrap());
        assert!(kept(again.state.ext.latest.entries()), "restart");
        assert!(kept(set_up_from(&again).state.ext.latest.entries()), "transfer");
        assert!(kept(&again.backup_content().unwrap().latest.entries().unwrap()), "backup");
    }

    #[test]
    fn only_a_message_the_contact_does_not_have_is_left_out_of_a_transfer() {
        let (mut alice, _, conversation, _) = verified();
        let id = sent(&mut alice, conversation, HOUR);
        for (what, there) in [("message", false), ("edit", true), ("maybeMessage", true), ("a later word", true)] {
            let entry = serde_json::json!({ "not_sent": [{ "conversation": conversation, "message": id, "what": what }] });
            alice.state.ext.not_sent = serde_json::from_value::<crate::client::state::StateExt>(entry).unwrap().not_sent;
            assert_eq!(transferred(&alice).contains(&id), there, "{what}");
        }
    }

    /// A message this device cannot encrypt again, tried without an answer
    /// or never tried.
    #[test]
    fn what_may_have_arrived_is_not_called_not_sent() {
        for (sends, word) in [(0, NotSent::Message), (1, NotSent::MaybeMessage)] {
            let (mut alice, clock, conversation, key) = verified();
            let contact = conversation.to_text();
            let id = MessageId::from_text(&now(alice.send_text(&contact, "a file, in truth")).unwrap()).unwrap();
            alice.messages.get_mut(conversation, &id).unwrap().content = crate::model::StoredContent::Unsupported { content_type: 5, schema: 1 };
            alice.state.pending[0].sends = sends;
            alice.check_failed(&contact, &key).unwrap();
            let (group, epoch) = (alice.state.groups[0].group_id.clone(), alice.state.groups[0].epoch);
            alice.note_replaced(&group, |e| e == epoch, T0);
            clock.set(T0 + 23 * HOUR + 1);
            alice.confirm_key(&contact, &key).unwrap();
            assert_eq!(alice.not_sent(&id), Some(word), "{sends} attempts");
        }
    }

    /// The feed says when the contact got the delete: that decides.
    #[test]
    fn a_delete_is_judged_by_its_place_in_the_feed() {
        for (hours, mark) in [(3, None), (5, Some(NotSent::Delete))] {
            for marked_before in [false, true] {
                let (mut alice, _, conversation, _) = verified();
                let id = sent(&mut alice, conversation, 20 * HOUR);
                now(alice.delete_for_everyone(conversation, &[id])).unwrap();
                if marked_before {
                    alice.mark_not_sent(conversation, id, NotSent::Delete);
                }
                let deposit = alice.state.pending.remove(0);
                alice.on_own_included(deposit, 9, T0 + hours * HOUR).unwrap();
                assert_eq!(alice.not_sent(&id), mark, "{hours} hours later, marked before: {marked_before}");
            }
        }
    }

    /// One of ours the contact has, `age` old.
    fn sent(alice: &mut Client, conversation: ConversationId, age: u64) -> MessageId {
        let id = alice.messages(&conversation.to_text()).iter().find(|m| m.from_me() && m.status != MessageStatus::Pending).unwrap().id;
        let record = alice.messages.get_mut(conversation, &id).unwrap();
        record.sent_at_ms = T0 - age;
        record.committed_at_ms = Some(T0 - age);
        id
    }

    /// The delete waited 5 hours, its target is past its 24.
    #[test]
    fn a_delete_whose_time_ended_during_a_short_hold_is_marked() {
        let (mut alice, clock, conversation, key) = verified();
        let contact = conversation.to_text();
        let id = sent(&mut alice, conversation, 20 * HOUR);
        now(alice.delete_for_everyone(conversation, &[id])).unwrap();
        assert_eq!(alice.state.pending.len(), 1, "queued");
        alice.check_failed(&contact, &key).unwrap();
        clock.set(T0 + 5 * HOUR);
        alice.confirm_key(&contact, &key).unwrap();
        let what: Vec<_> = alice.state.ext.not_sent.iter().map(|n| (n.message, n.what.view())).collect();
        assert_eq!(what, [(id, NotSent::Delete)], "the contact refuses it by now");
    }

    /// A text that may have arrived (sent, no answer) and its
    /// delete: the delete must still go.
    #[test]
    fn a_delete_of_a_text_that_may_have_arrived_is_sent_again() {
        let (mut alice, clock, conversation, key) = verified();
        let contact = conversation.to_text();
        let id = MessageId::from_text(&now(alice.send_text(&contact, "secret")).unwrap()).unwrap();
        alice.state.pending[0].sends = 1;
        now(alice.delete_for_everyone(conversation, &[id])).unwrap();
        assert_eq!(alice.state.pending.len(), 2);
        alice.check_failed(&contact, &key).unwrap();
        let (group, epoch) = (alice.state.groups[0].group_id.clone(), alice.state.groups[0].epoch);
        alice.note_replaced(&group, |e| e == epoch, T0);
        clock.set(T0 + 23 * HOUR + 1);
        alice.confirm_key(&contact, &key).unwrap();
        assert!(alice.state.pending.is_empty(), "all taken back");
        let kinds: Vec<_> = alice.state.ext.held.iter().map(|h| h.content_type).collect();
        assert!(kinds.contains(&crate::model::ContentType::Delete) || !alice.state.ext.not_sent.is_empty(), "delete dropped without a word: {kinds:?}");
    }
}

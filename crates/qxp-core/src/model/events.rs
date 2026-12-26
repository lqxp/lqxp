//! Events of the client for the user interface, and alarms.

use serde::{Deserialize, Serialize};

use super::call::{CallHostEvent, CallMedia, CallReaction, CallState, MediaFlags, PeerChange, RelayMessage, SignalPayload};
use super::group::MemberRef;
use super::ids::{CallId, CallPeer, ContactKeyId, ConversationId, MessageId, Slot};
use super::message::MessageRecord;
use super::settings::NotifyDetail;
use super::views::DeliveryStatus;
use crate::client::state::ClientEvent as StateEvent;

/// Something the user must see: the server or a contact misbehaved, or
/// data was lost. Serialized names are the kinds the core has always used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "kebab-case")]
pub enum Alarm {
    TransparencyLogRollback,
    TransparencyLogFork,
    TransparencyLogSplitView,
    TransparencyLogProofRefused,
    /// The latest log head enough witnesses cosigned is more than an hour
    /// old by this device's clock: the server holds newer heads back, or
    /// the clock is off. No token is used until a fresh head comes.
    TransparencyLogStale,
    TokenKeyDuplicate,
    TokenKeyGeneration,
    /// The log shows a new generation of a token key in use: an emergency
    /// rotation, rare and the same for every client.
    TokenKeyRotated,
    /// Two issuer keys logged for one badge and month: a key that marks
    /// whoever it was issued to.
    BadgeKeyDuplicate,
    DepositOmitted,
    InviteReused,
    InviteBadWelcome,
    InviteDuplicateContact,
    RemovedFromConversation,
    /// The contact's devices sent a commit adding or updating a member
    /// under another contact key, or changing what a one-to-one group never
    /// changes; or a message came from such a member. Refused.
    ConversationForeignMember,
    FeedSplitView,
    FeedProofRefused,
    FeedEquivocation,
    FeedBadSignature,
    /// A final checkpoint of a crossed feed epoch ends before the next
    /// epoch starts, or does not extend our head, or was withheld.
    FeedEpochGap,
    RetryOverflow,
    /// Signed configuration.
    ConfigInvalid,
    ConfigRollback,
    ConfigKeyChanged,
    ConfigExpired,
    ConfigSplitView,
    ConfigNotLogged,
    /// Web release: not in the transparency log, or below the
    /// minimum version of the configuration, or two manifests logged.
    ReleaseNotLogged,
    ReleaseBelowMinimum,
    ReleaseSplitView,
    /// Two different app artifacts logged for one platform and version.
    AppReleaseSplitView,
    /// The Poste served an older account backup than one this device saw
    /// or than the highest version in the transparency log.
    BackupRollback,
    /// The backup served is not the one logged for its version, or the
    /// log holds a version of this backup whose signature is not valid.
    BackupLogMismatch,
    /// A counter of a conversation was skipped and its item never came:
    /// withheld from this client.
    MessageWithheld,
    /// A file chunk failed authentication twice: the Poste served bytes
    /// that are not the chunk the manifest names.
    AttachmentCorrupt,
    /// The default channel: two signed heads that do not extend one
    /// another, a head older than one verified, or leaves that do not
    /// hash to the signed root. Reading stops until acknowledged.
    ChannelSplitView,
    /// Channel leaves under a signed head missing on the live push and
    /// again when fetched.
    ChannelWithheld,
    /// A channel entry under a witnessed head breaks the rules (forged,
    /// replayed, out of order): the Poste appended what it must refuse.
    ChannelEntryRejected,
    /// A signed channel head stayed without enough witness cosignatures
    /// for two minutes of asking: its posts are not shown.
    ChannelNotWitnessed,
    /// The channel owner's revocation of a moderator is still not in the
    /// log an hour after it was handed to the Poste.
    ChannelRevocationWithheld,
    /// The peer's contact key logged in the transparency log is not the
    /// key this conversation uses: someone may sit in the middle.
    ContactKeyMismatch,
    /// Another contact key is logged under this device's own label of a
    /// conversation.
    ContactKeyConflict,
    /// Two key-transparency map roots in the log that do not follow each
    /// other (an epoch skipped or repeated, or a map that shrank).
    KtMapSplitView,
    /// This device's own contact-key entry was taken by the server but is
    /// still not in the key-transparency map several epochs later.
    ContactKeyWithheld,
    /// The peer rotated its contact key (a commit signed by its previous
    /// key): the safety number changed and must be compared again.
    ContactKeyChanged,
    /// A device certificate this household did not issue is logged for
    /// one of its conversations: someone certified another device.
    DeviceCertUnknown,
    /// The peer's contact key is revoked in the transparency log (the
    /// device holding it was lost): the invitation is refused, or the
    /// conversation stops; the contact must invite again.
    ContactKeyRevoked,
    /// A device of the peer certified for one conversation is still not
    /// logged by its household long after it joined: someone holding the
    /// peer's contact key may have added it behind the peer's back.
    PeerDeviceUnlogged,
    /// An alarm kind of a newer core.
    Unknown,
}

impl Alarm {
    /// The alarm of a kind name (`Unknown` when not known).
    #[must_use]
    pub fn from_kind(kind: &str) -> Self {
        serde_json::from_value(serde_json::Value::String(kind.to_owned())).unwrap_or(Self::Unknown)
    }

    /// The serialized kind name (`"feed-split-view"`, …).
    #[must_use]
    pub fn kind(self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(kind)) => kind,
            _ => "unknown".to_owned(),
        }
    }
}

impl From<crate::signedconfig::ConfigFault> for Alarm {
    fn from(f: crate::signedconfig::ConfigFault) -> Self {
        use crate::signedconfig::ConfigFault as F;
        match f {
            F::Invalid => Self::ConfigInvalid,
            F::Rollback => Self::ConfigRollback,
            F::KeyChanged => Self::ConfigKeyChanged,
            F::Expired => Self::ConfigExpired,
            F::SplitView => Self::ConfigSplitView,
            F::NotLogged => Self::ConfigNotLogged,
        }
    }
}

impl From<crate::translog::LogFault> for Alarm {
    fn from(f: crate::translog::LogFault) -> Self {
        use crate::translog::LogFault as F;
        match f {
            F::Rollback => Self::TransparencyLogRollback,
            F::Fork => Self::TransparencyLogFork,
            F::DuplicateKey => Self::TokenKeyDuplicate,
            F::BadGeneration => Self::TokenKeyGeneration,
            F::ConfigSplit => Self::ConfigSplitView,
            F::ReleaseSplit => Self::ReleaseSplitView,
            F::KtMapSplit => Self::KtMapSplitView,
            F::DuplicateBadgeKey => Self::BadgeKeyDuplicate,
            F::AppReleaseSplit => Self::AppReleaseSplitView,
        }
    }
}

/// Longest text a notification shows, in characters.
pub const NOTIFICATION_TEXT_CHARS: usize = 120;

/// What a notification shows, already cut down to what the user allowed:
/// the page renders it as given ("New message" in the user's language
/// for `newMessage`) and never reads the message itself for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum NotificationContent {
    NewMessage,
    Sender { name: String },
    /// `text`: the first line, at most [`NOTIFICATION_TEXT_CHARS`].
    SenderAndText { name: String, text: String },
}

impl NotificationContent {
    /// What `detail` allows for `message`, from the contact named `name`.
    /// Without a name, or for a message without text, it shows less.
    #[must_use]
    pub fn of(detail: NotifyDetail, name: &str, message: &MessageRecord) -> Self {
        if name.is_empty() {
            return Self::NewMessage;
        }
        match (detail, message.text()) {
            (NotifyDetail::Hidden, _) => Self::NewMessage,
            (NotifyDetail::SenderAndText, Some(body)) => Self::SenderAndText {
                name: name.to_owned(),
                text: body.lines().next().unwrap_or_default().chars().take(NOTIFICATION_TEXT_CHARS).collect(),
            },
            _ => Self::Sender { name: name.to_owned() },
        }
    }
}

/// Events, drained by the platform.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ClientEvent {
    ConversationAdded { conversation: ConversationId },
    Message { conversation: ConversationId, message: MessageId },
    /// An edit or a reaction changed a message already shown: render it
    /// again.
    MessageChanged { conversation: ConversationId, message: MessageId },
    /// The contact or a group member read our messages up to `upTo`
    /// (shown only while our own read receipts are on): render our
    /// bubbles again.
    MessagesRead { conversation: ConversationId, up_to: MessageId },
    /// The contact or a group member received our messages up to `upTo`:
    /// render our bubbles again.
    MessagesDelivered { conversation: ConversationId, up_to: MessageId },
    /// A disappearing message reached its time and was erased: remove it.
    MessageExpired { conversation: ConversationId, message: MessageId },
    MessageStatus { message: MessageId, status: DeliveryStatus },
    /// A message to tell the user about while the page is hidden, with
    /// only what the settings allow; `unread` counts the conversation's
    /// unseen messages. A newer one of the same conversation replaces it
    /// until the events are taken. `silent`: the sender asked for it to
    /// make no sound or vibration (best effort, the sender's choice).
    Notification {
        conversation: ConversationId,
        message: MessageId,
        unread: u32,
        content: NotificationContent,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        silent: bool,
    },
    /// The contact of this conversation sent a new profile.
    ProfileChanged { conversation: ConversationId },
    /// Another device of the account changed our profile, or a picture of
    /// it arrived: read `profile`, `avatar`, `banner`, `voiceHello` again.
    OwnProfileChanged,
    /// `conversation`: the conversation concerned, when known (e.g. the
    /// contact whose message was withheld).
    Alarm {
        alarm: Alarm,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        conversation: Option<ConversationId>,
    },
    /// Slots whose messages the server no longer had (retention).
    MessagesLost { from_slot: Slot, to_slot: Slot },
    /// The peer of an open conversation is typing (repeated while it goes
    /// on) or stopped. Never message content; hide it after `TYPING_SHOW_MS` without a new event.
    TypingChanged { conversation: ConversationId, typing: bool },
    /// Posts of the default channel were verified, removed or restored,
    /// or its health changed: read `channelPosts` and `channelStatus` again.
    ChannelUpdated,
    /// Read `attachmentState` of this message again.
    Attachment { message: MessageId },
    /// A contact calls: ring until a `callState` event ends it.
    CallIncoming { call: CallId, conversation: ConversationId, media: CallMedia },
    /// An invitation that can no longer ring: read after its ring time, or
    /// in a later epoch of the conversation than the one it was sent in.
    CallMissed { conversation: ConversationId, media: CallMedia },
    CallState { call: CallId, state: CallState },
    CallPeer { call: CallId, peer: CallPeer, change: PeerChange },
    /// Session data from a member, for the media layer.
    CallSignal { call: CallId, from: CallPeer, payload: SignalPayload },
    CallMediaState { call: CallId, peer: CallPeer, media: MediaFlags },
    /// A member reacted: show it once over its tile.
    CallReaction { call: CallId, peer: CallPeer, reaction: CallReaction },
    /// The media relay answered a request of ours or moved our receive slots.
    CallRelay { call: CallId, message: RelayMessage },
    /// A host control of a group call took effect.
    CallHost { call: CallId, event: CallHostEvent },
    /// Members, roles or epoch of a group changed.
    GroupChanged { conversation: ConversationId },
    /// A group message names this member, or everyone: counted on the
    /// conversation badge, highlighted in the chat.
    Mentioned { conversation: ConversationId, message: MessageId },
    /// Votes or the state of a poll changed.
    PollUpdated { conversation: ConversationId, poll: MessageId },
    /// A join request waits for our decision (`groupJoinRequests`).
    JoinRequested { conversation: ConversationId },
    /// Something of this conversation cannot be opened before the app is
    /// updated: a direct invitation from this contact (it is kept and
    /// opens after the update), a request to join this group, or the
    /// answer to ours. Said once: "made with a newer version".
    UpdateNeeded { conversation: ConversationId },
    /// A commit or proposals of member `by` broke the group policy: every
    /// member skipped it (counted in `groupPolicyRejected`).
    GroupChangeRefused { conversation: ConversationId, by: MemberRef },
    /// A change of ours (role, settings, members) lost to a concurrent
    /// commit, or a message in a Kêr room was overtaken by one, and it
    /// could not be made again on the new epoch, usually
    /// because the winner took the right to make it: show it as not done.
    /// `message`: that message, or the one that edit, reaction or vote was
    /// about, when it is one shown here.
    GroupChangeLost {
        conversation: ConversationId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<MessageId>,
    },
    /// A contact restored its account from its recovery words: a member
    /// replaced all its devices by a new one under the same contact key
    /// (same safety number). Show it in the conversations with that key.
    ContactRestored { contact_key: ContactKeyId },
    /// A device of the user was added, renamed or revoked, or this device
    /// was revoked: read `householdDevices` again.
    DevicesChanged,
}

impl ClientEvent {
    /// The typed event of a client event (`None` for an event carrying an
    /// identifier that is not one: never produced by this core).
    #[must_use]
    pub fn from_state(event: &StateEvent) -> Option<Self> {
        Self::from_state_about(event, None)
    }

    /// As [`Self::from_state`], with the conversation an alarm is about
    /// (dropped when it is not a conversation id).
    #[must_use]
    pub fn from_state_about(event: &StateEvent, conversation: Option<&str>) -> Option<Self> {
        Some(match event {
            StateEvent::ContactAdded { contact_id } => Self::ConversationAdded {
                conversation: ConversationId::from_text(contact_id).ok()?,
            },
            StateEvent::Message { contact_id, message_id } => Self::Message {
                conversation: ConversationId::from_text(contact_id).ok()?,
                message: MessageId::from_text(message_id).ok()?,
            },
            StateEvent::MessageChanged { contact_id, message_id } => Self::MessageChanged {
                conversation: ConversationId::from_text(contact_id).ok()?,
                message: MessageId::from_text(message_id).ok()?,
            },
            StateEvent::MessagesRead { contact_id, message_id } => Self::MessagesRead {
                conversation: ConversationId::from_text(contact_id).ok()?,
                up_to: MessageId::from_text(message_id).ok()?,
            },
            StateEvent::MessagesDelivered { contact_id, message_id } => Self::MessagesDelivered {
                conversation: ConversationId::from_text(contact_id).ok()?,
                up_to: MessageId::from_text(message_id).ok()?,
            },
            StateEvent::MessageExpired { contact_id, message_id } => Self::MessageExpired {
                conversation: ConversationId::from_text(contact_id).ok()?,
                message: MessageId::from_text(message_id).ok()?,
            },
            StateEvent::OwnProfileChanged => Self::OwnProfileChanged,
            StateEvent::ProfileChanged { contact_id } => Self::ProfileChanged {
                conversation: ConversationId::from_text(contact_id).ok()?,
            },
            StateEvent::MessageStatus { message_id, status } => Self::MessageStatus {
                message: MessageId::from_text(message_id).ok()?,
                status: DeliveryStatus::from_state(status, None),
            },
            StateEvent::Notify { contact_id, message_id, unread, content, silent } => Self::Notification {
                conversation: ConversationId::from_text(contact_id).ok()?,
                message: MessageId::from_text(message_id).ok()?,
                unread: *unread,
                content: content.clone(),
                silent: *silent,
            },
            StateEvent::Alarm { kind } => Self::Alarm {
                alarm: Alarm::from_kind(kind),
                conversation: conversation.and_then(|c| ConversationId::from_text(c).ok()),
            },
            StateEvent::Lost { from_slot, to_slot } => Self::MessagesLost {
                from_slot: Slot(*from_slot),
                to_slot: Slot(*to_slot),
            },
            StateEvent::Typing { contact_id, typing } => Self::TypingChanged {
                conversation: ConversationId::from_text(contact_id).ok()?,
                typing: *typing,
            },
            StateEvent::ChannelUpdated => Self::ChannelUpdated,
            StateEvent::Attachment { message_id } => Self::Attachment { message: MessageId::from_text(message_id).ok()? },
            StateEvent::GroupChanged { conversation } => Self::GroupChanged {
                conversation: ConversationId::from_text(conversation).ok()?,
            },
            StateEvent::Mentioned { conversation, message_id } => Self::Mentioned {
                conversation: ConversationId::from_text(conversation).ok()?,
                message: MessageId::from_text(message_id).ok()?,
            },
            StateEvent::PollUpdated { conversation, poll } => Self::PollUpdated {
                conversation: ConversationId::from_text(conversation).ok()?,
                poll: MessageId::from_text(poll).ok()?,
            },
            StateEvent::JoinRequested { conversation } => Self::JoinRequested {
                conversation: ConversationId::from_text(conversation).ok()?,
            },
            StateEvent::UpdateNeeded { conversation } => Self::UpdateNeeded {
                conversation: ConversationId::from_text(conversation).ok()?,
            },
            StateEvent::GroupChangeLost { conversation, message } => Self::GroupChangeLost {
                conversation: ConversationId::from_text(conversation).ok()?,
                message: message.as_deref().and_then(|m| MessageId::from_text(m).ok()),
            },
            StateEvent::GroupChangeRefused { conversation, by } => Self::GroupChangeRefused {
                conversation: ConversationId::from_text(conversation).ok()?,
                by: MemberRef(ContactKeyId::from_text(by).ok()?),
            },
            StateEvent::ContactRestored { contact_key } => Self::ContactRestored {
                contact_key: ContactKeyId::from_text(contact_key).ok()?,
            },
            StateEvent::DevicesChanged => Self::DevicesChanged,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every alarm the core raises is typed (`Client::alarm` takes an
    /// [`Alarm`]); the fault names of the log and the configuration map to
    /// the same kind, and every kind round-trips.
    #[test]
    fn every_raised_alarm_kind_is_typed() {
        use crate::signedconfig::ConfigFault;
        use crate::translog::LogFault;
        let sources = [
            include_str!("../client/account.rs"),
            include_str!("../client/backup.rs"),
            include_str!("../client/channel.rs"),
            include_str!("../client/config.rs"),
            include_str!("../client/feedconn.rs"),
            include_str!("../client/inbox.rs"),
            include_str!("../client/inclusion.rs"),
            include_str!("../client/invite.rs"),
            include_str!("../client/kt.rs"),
            include_str!("../client/maintenance.rs"),
            include_str!("../client/mod.rs"),
        ];
        let mut raised = 0;
        for source in sources {
            assert!(!source.contains("alarm(\""), "an alarm raised by name");
            raised += source.matches("alarm(Alarm::").count() + source.matches("alarm_about(Alarm::").count();
        }
        assert!(raised >= 20, "{raised}");
        let faults = [
            ConfigFault::Invalid,
            ConfigFault::Rollback,
            ConfigFault::KeyChanged,
            ConfigFault::Expired,
            ConfigFault::SplitView,
            ConfigFault::NotLogged,
        ];
        for f in faults {
            assert_eq!(Alarm::from(f).kind(), f.alarm());
        }
        let logs = [
            LogFault::Rollback,
            LogFault::Fork,
            LogFault::DuplicateKey,
            LogFault::BadGeneration,
            LogFault::ConfigSplit,
            LogFault::ReleaseSplit,
            LogFault::AppReleaseSplit,
            LogFault::KtMapSplit,
            LogFault::DuplicateBadgeKey,
        ];
        for f in logs {
            assert_eq!(Alarm::from(f).kind(), f.alarm());
        }
        for kind in [
            "message-withheld",
            "deposit-omitted",
            "feed-proof-refused",
            "backup-rollback",
            "backup-log-mismatch",
            "contact-key-mismatch",
            "contact-key-conflict",
            "contact-key-changed",
            "device-cert-unknown",
            "peer-device-unlogged",
        ] {
            assert_eq!(Alarm::from_kind(kind).kind(), kind);
        }
        assert_eq!(Alarm::from_kind("from-the-future"), Alarm::Unknown);
    }

    #[test]
    fn a_notification_shows_only_what_its_detail_allows() {
        use crate::client::MessageStatus;
        use crate::model::{Author, ContactKeyId, ExpiryTimer, Seq, StoredContent, TextFormat};
        let record = |content| MessageRecord {
            id: MessageId::from_bytes([2; 16]),
            conversation: ConversationId::from_bytes([1; 16]),
            author: Author::Peer { leaf: 1, contact_key: ContactKeyId::from_bytes([3; 32]) },
            content,
            sent_at_ms: 0,
            seq: Some(Seq(9)),
            status: MessageStatus::Received,
            committed_at_ms: Some(0),
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: crate::model::RecordExtras::default(),
        };
        let long = format!("{}\nsecond line", "é".repeat(NOTIFICATION_TEXT_CHARS + 5));
        let text = record(StoredContent::Text { body: long, format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false });
        let other = record(StoredContent::Unsupported { content_type: 99, schema: 1 });
        let line = record(StoredContent::ExpiryChange { timer: ExpiryTimer::Min1 });
        let sender = NotificationContent::Sender { name: "Alice".into() };

        for m in [&text, &other, &line] {
            assert_eq!(NotificationContent::of(NotifyDetail::Hidden, "Alice", m), NotificationContent::NewMessage);
            assert_eq!(NotificationContent::of(NotifyDetail::Sender, "Alice", m), sender);
            // A contact without a name: nothing to show but "New message".
            assert_eq!(NotificationContent::of(NotifyDetail::SenderAndText, "", m), NotificationContent::NewMessage);
        }
        let NotificationContent::SenderAndText { name, text: shown } = NotificationContent::of(NotifyDetail::SenderAndText, "Alice", &text)
        else {
            panic!("no text");
        };
        assert_eq!((name.as_str(), shown.chars().count()), ("Alice", NOTIFICATION_TEXT_CHARS));
        assert!(shown.chars().all(|c| c == 'é'), "first line only");
        assert_eq!(NotificationContent::of(NotifyDetail::SenderAndText, "Alice", &other), sender);
        assert_eq!(
            serde_json::to_value(NotificationContent::NewMessage).unwrap(),
            serde_json::json!({ "type": "newMessage" })
        );
        assert_eq!(
            serde_json::to_value(NotificationContent::SenderAndText { name: "A".into(), text: "t".into() }).unwrap(),
            serde_json::json!({ "type": "senderAndText", "name": "A", "text": "t" })
        );
    }

    #[test]
    fn events_convert_and_serialize_tagged() {
        let id = ConversationId::from_bytes([1; 16]).to_text();
        let event = ClientEvent::from_state(&StateEvent::ContactAdded { contact_id: id.clone() }).unwrap();
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            serde_json::json!({ "type": "conversationAdded", "conversation": id })
        );
        assert!(ClientEvent::from_state(&StateEvent::ContactAdded { contact_id: "short".into() }).is_none());
        let alarm = ClientEvent::from_state(&StateEvent::Alarm { kind: "feed-split-view".into() }).unwrap();
        assert_eq!(alarm, ClientEvent::Alarm { alarm: Alarm::FeedSplitView, conversation: None });
        assert_eq!(serde_json::to_value(&alarm).unwrap(), serde_json::json!({ "type": "alarm", "alarm": "feed-split-view" }));
        let withheld = StateEvent::Alarm { kind: "message-withheld".into() };
        let about = ClientEvent::from_state_about(&withheld, Some(&id)).unwrap();
        assert_eq!(
            serde_json::to_value(&about).unwrap(),
            serde_json::json!({ "type": "alarm", "alarm": "message-withheld", "conversation": id })
        );
        let message = MessageId::from_bytes([2; 16]);
        let notify = StateEvent::Notify {
            contact_id: id.clone(),
            message_id: message.to_text(),
            unread: 3,
            content: NotificationContent::NewMessage,
            silent: false,
        };
        assert_eq!(
            serde_json::to_value(ClientEvent::from_state(&notify).unwrap()).unwrap(),
            serde_json::json!({
                "type": "notification", "conversation": id, "message": message.to_text(), "unread": 3,
                "content": { "type": "newMessage" },
            })
        );
        let quiet = StateEvent::Notify {
            contact_id: id.clone(),
            message_id: message.to_text(),
            unread: 3,
            content: NotificationContent::NewMessage,
            silent: true,
        };
        assert_eq!(serde_json::to_value(ClientEvent::from_state(&quiet).unwrap()).unwrap()["silent"], serde_json::json!(true));
        // Not a conversation id: the alarm stays, without a conversation.
        assert_eq!(
            ClientEvent::from_state_about(&withheld, Some("short")),
            Some(ClientEvent::Alarm { alarm: Alarm::MessageWithheld, conversation: None })
        );
    }
}

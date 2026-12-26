//! Content of group conversations: membership-independent events (title,
//! mutes, moderator deletes, ban list, invites, pins), polls and reports.
//! Members are named by their per-group contact key, never by a leaf: a
//! person's devices share it, so a mute or a vote covers all of them.

use serde::{Deserialize, Serialize};

use super::ids::{ContactKeyId, ConversationId, Day, Epoch, GroupLinkSecret, InviteId, InviteSecret, MessageId};
use super::settings::ExpiryTimer;
use super::kinds::GroupKind;

/// A member of a group: the hash of its per-group contact key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(transparent)]
pub struct MemberRef(pub ContactKeyId);

/// A role in a group; anyone without one is a plain member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum GroupRole {
    Owner,
    Admin,
    Moderator,
}

/// Who may join a group: by invitation only, on a request an admin
/// accepts, or anyone with a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum JoinRule {
    InviteOnly,
    Approval,
    Open,
}

/// Rights of a role, as a bit set (the group policy carries the bits).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(transparent)]
pub struct Permissions(u32);

impl Permissions {
    pub const INVITE: Self = Self(1);
    pub const APPROVE: Self = Self(1 << 1);
    pub const REMOVE: Self = Self(1 << 2);
    pub const BAN: Self = Self(1 << 3);
    pub const MUTE: Self = Self(1 << 4);
    pub const DELETE_ANY: Self = Self(1 << 5);
    pub const MANAGE_ROLES: Self = Self(1 << 6);
    pub const MANAGE_POLICY: Self = Self(1 << 7);
    pub const LOCK_CHAT: Self = Self(1 << 8);
    /// The room is listed for the member, who may join it.
    pub const VIEW: Self = Self(1 << 9);
    pub const SEND: Self = Self(1 << 10);
    pub const SEND_MEDIA: Self = Self(1 << 11);
    pub const EMBED_LINKS: Self = Self(1 << 12);
    pub const POLLS: Self = Self(1 << 13);
    pub const PIN: Self = Self(1 << 14);
    pub const START_CALLS: Self = Self(1 << 15);
    pub const SPEAK: Self = Self(1 << 16);
    pub const VIDEO: Self = Self(1 << 17);
    pub const SCREEN: Self = Self(1 << 18);
    pub const STAGE_MODERATE: Self = Self(1 << 19);
    pub const MENTION_EVERYONE: Self = Self(1 << 20);
    pub const MANAGE_EVENTS: Self = Self(1 << 21);
    /// Change the state of a Kêr: its description, categories, rooms and
    /// channels.
    pub const MANAGE_KER: Self = Self(1 << 22);
    pub const ADD_BOTS: Self = Self(1 << 23);
    pub const BYPASS_SLOW: Self = Self(1 << 24);
    pub const ALL: Self = Self((1 << 25) - 1);
    /// The rights a role of a classic or community group holds: the
    /// others are a Kêr's, where rooms have no role entries.
    pub const GROUP: Self = Self((1 << 9) - 1);

    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// The set of `bits`, or `None` if one is unknown.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// A group as the user interface lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct GroupView {
    pub conversation: ConversationId,
    pub name: String,
    pub kind: GroupKind,
    /// Disappearing-message timer of the current epoch.
    pub timer: ExpiryTimer,
    pub members: u32,
    pub devices: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub own_role: Option<GroupRole>,
    pub epoch: Epoch,
    /// This device was removed: nothing more is read or sent.
    pub removed: bool,
    /// Only members with a role may write.
    pub locked: bool,
    /// Seconds a plain member waits between two messages (0: off).
    pub slow_mode_s: u16,
    /// Something was received that cannot be shown before what the feed put
    /// ahead of it comes, or can be read. What is shown is not up to date.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub behind: bool,
    /// A later version of the app changed this Kêr in a way this one cannot
    /// read: nothing more is judged or changed there until it is updated.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub needs_update: bool,
}

/// The description and the image of a group, as its info sheet shows
/// them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct GroupInfoView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub description: Option<String>,
    /// The image's media cache entry, to open with `openMedia`; absent
    /// while it is fetched, or when the group has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub image: Option<crate::model::MediaId>,
    /// The group has an image, fetched or not.
    pub has_image: bool,
    /// We may change them (the right to manage the policy).
    pub may_edit: bool,
}

/// A member of a group: never a leaf index or a key, only the hash of its
/// contact key, its role and how many devices it has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct GroupMemberView {
    pub member: MemberRef,
    /// The name the member chose when it joined (carried in its leaf).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub role: Option<GroupRole>,
    pub devices: u16,
    /// MLS leaves of the member's devices in the current epoch, ascending:
    /// a call tile names its leaf (`CallPeerView.leaf`).
    pub leaves: Vec<u32>,
    pub me: bool,
    /// Muted until then (this device's clock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub muted_until_ms: Option<u64>,
    /// This device verified the member (`setGroupMemberVerified`).
    pub verified: bool,
}

/// The policy of a group's current epoch, which every member agrees on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct GroupPolicyView {
    pub kind: GroupKind,
    pub join: JoinRule,
    /// Chat locked: only members with a role post.
    pub locked: bool,
    pub slow_mode_seconds: u16,
    /// People, not devices.
    pub member_cap: u16,
    pub timer: ExpiryTimer,
    /// Members banned.
    pub bans: u32,
    /// Group calls on: off, no member's client rings the group or joins
    /// its voice room.
    pub calls_enabled: bool,
    /// Only the owner and the admins start a call or open the voice room;
    /// a ring from anyone else is hidden by every member.
    pub calls_admins_only: bool,
}

/// Policy fields to change in one commit; the others stay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct GroupPolicyChange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub join: Option<JoinRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub locked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub slow_mode_seconds: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub member_cap: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub calls_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub calls_admins_only: Option<bool>,
}

/// The member-list fingerprint of a group: words over every
/// device of every member, which members compare out of band, and the
/// epoch it was read in. Same words, same devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct MemberListFingerprint {
    pub words: Vec<String>,
    pub epoch: u64,
}

/// A join request waiting for an admin's decision: the name the requester
/// chose and the request's nonce, which names it in a decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct JoinRequestView {
    pub request: String,
    pub display_name: String,
    pub invite: InviteId,
}

/// One of our open invite links (revoked, expired and used-up ones are
/// not listed): `uses` 0 is unlimited; valid through `expires_day`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct InviteLinkView {
    pub invite: InviteId,
    pub uses: u16,
    pub used: u16,
    pub approval: bool,
    pub expires_day: Day,
}

/// What an invite link shows before joining, read from its card (one of
/// the card's reads; no use of the link is spent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct GroupLinkPreview {
    pub title: String,
    pub kind: GroupKind,
    /// An admin decides each request.
    pub approval: bool,
    /// Joins the link allows, 0 for unlimited.
    pub uses: u16,
    /// Last UTC day the link works.
    pub expires_day: Day,
}

/// A moderation or membership action, as the admin log lists it.
/// Externally tagged: the group record keeps it in postcard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AdminAction {
    Added { member: MemberRef },
    Removed { member: MemberRef },
    Banned { member: MemberRef },
    Unbanned { member: MemberRef },
    /// `role` absent: back to plain member.
    RoleChanged { member: MemberRef, role: Option<GroupRole> },
    /// Join rule, lock, slow mode, timer or member cap.
    SettingsChanged,
    Muted { member: MemberRef, until_ms: u64 },
    Unmuted { member: MemberRef },
    MessagesDeleted { count: u16 },
}

/// One line of a group's admin log: who did what, when this device
/// learned it (its own clock).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct AdminLogEntry {
    pub at_ms: u64,
    pub actor: MemberRef,
    pub action: AdminAction,
}

pub const MAX_MENTIONS: usize = 16;
pub const MAX_TITLE_BYTES: usize = 64;
pub const MAX_DESCRIPTION_BYTES: usize = 512;
/// Messages one moderator delete or one delete for everyone names.
pub const MAX_DELETE_TARGETS: usize = 16;
pub const MAX_QUESTION_BYTES: usize = 300;
pub const MIN_POLL_OPTIONS: usize = 2;
pub const MAX_POLL_OPTIONS: usize = 10;
pub const MAX_OPTION_BYTES: usize = 100;

/// Group state changes that live in the feed order rather than in the MLS
/// group context: frequent or large ones, checked against the roles of the
/// epoch they arrive in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(tag = "event", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum GroupEvent {
    /// `title` is not used (each member names a group); `icon` is the
    /// manifest of the group's image, one avatar object.
    Metadata {
        title: String,
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "wasm", tsify(optional))]
        icon: Option<Vec<u8>>,
    },
    Mute { member: MemberRef, until_ms: u64 },
    Unmute { member: MemberRef },
    ModeratorDelete { targets: Vec<MessageId> },
    BanEntry { member: MemberRef },
    Unban { member: MemberRef },
    InviteCreated { invite_id: InviteId, secret: InviteSecret, uses: u16, approval: bool, expires_day: Day },
    InviteRevoked { invite_id: InviteId },
    Pin { target: MessageId },
    /// A direct invitation to a group, sent in a one-to-one conversation:
    /// the link of a single-use invite without approval.
    Invitation { link: GroupLinkSecret, title: String },
    Unpin { target: MessageId },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct PollCreate {
    pub question: String,
    pub options: Vec<String>,
    pub multi: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub closes_at_day: Option<Day>,
}

/// A vote replaces the member's previous one; `choices` is a bit set of
/// option indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct PollVote {
    pub poll: MessageId,
    pub choices: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct PollClose {
    pub poll: MessageId,
}

/// A poll as every member tallies it: the last vote of each member in feed
/// order before the close. Votes are visible to the group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct PollView {
    pub poll: MessageId,
    pub question: String,
    pub options: Vec<PollOptionView>,
    pub multi: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub closes_at_day: Option<Day>,
    pub closed: bool,
    /// Members who voted.
    pub voters: u32,
    /// Our current vote (0: none).
    pub own_choices: u16,
    /// Our vote counts here, but came so near the closing day that members
    /// who read it after the close may not count it.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub own_vote_uncertain: bool,
    /// We wrote the poll and it is still open.
    pub can_close: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct PollOptionView {
    pub text: String,
    pub voters: Vec<MemberRef>,
}

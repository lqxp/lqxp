//! Invite links and join requests of a group.
//!
//! Two secrets per invite. The admin secret ([`InviteSecret`], the one
//! `GroupEvent::InviteCreated` shares with the other admins inside the
//! group) derives the invite id, the X-Wing key that opens join requests,
//! and the link secret. The link secret (the URL fragment, never sent to a
//! server) derives the invite card object, the request labels and the
//! envelope key of requests. Whoever holds only the link can read the card
//! and seal a request, but not open anyone else's request.
//!
//! ```text
//! card     = version 1 ‖ group_id 32 ‖ kind u8 ‖ approval u8 ‖ expires_day u32
//!            ‖ uses u16 (0: unlimited) ‖ approvers u16 ‖ request key 1216
//!            ‖ title_len u8 ‖ title
//! request  = version 1 ‖ nonce 32 ‖ KeyPackage object (id 32 ‖ read cap 32
//!            ‖ key 32 ‖ class u8 ‖ digest 32) ‖ name_len u8 ‖ name
//!            HPKE base mode (X-Wing, HKDF-SHA-256, ChaCha20-Poly1305) to the
//!            request key, info = "qxp/join-request/v1" ‖ label, AAD = label,
//!            inside an envelope under the request label of the day
//! reply    = version 1 ‖ 1 ‖ welcome_len u16 ‖ Carried ‖ tree_len u16 ‖ Carried
//!            ‖ snapshot_len u16 ‖ Carried ‖ title_len u8 ‖ title
//!          | version 1 ‖ 2                                  (denied)
//!            in an envelope under a label derived from the request nonce
//! ```
//!
//! A use is counted when an admin accepts a valid request,
//! never when the card is read: link previews cost nothing. Each request
//! nonce is opened once; a replay, a request for a revoked, expired or used
//! up invite, and a request sealed to another invite's key are refused and
//! counted ([`InviteDrops`]).
//!
//! The Poste sees the card object, request deposits under one label per
//! invite and day, and replies under one-time labels: never the group.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::LabelAt;
use crate::label::{Class, EpochKeys};

use crate::bundle::{self, Carried};
use crate::envelope::{open_envelope, open_invite_object, seal_envelope, seal_object_with, ObjectKeys, ObjectRef, SealedObject};
use crate::household::pairing::{XWING_ENC_LEN, XWING_PK_LEN};
use crate::model::{Day, GroupKind, InviteId, InviteSecret, Label};
use crate::seams::OutgoingDeposit;
use crate::{kdf, CoreError, Result};

pub const CARD_VERSION: u8 = 1;
pub const REQUEST_VERSION: u8 = 1;
pub const REPLY_VERSION: u8 = 1;
/// Longest group title on a card and display name in a request, in bytes.
pub const MAX_NAME_BYTES: usize = 64;
/// An invite lives at most a week (the Poste keeps the card 168 h).
pub const MAX_INVITE_DAYS: u32 = 7;
/// Live invites one device keeps for one group.
pub const MAX_INVITES: usize = 16;
/// Requests waiting for a decision; more are refused as used up until
/// some are decided.
pub const MAX_PENDING_REQUESTS: usize = 64;
/// Request nonces remembered per invite (replays); the oldest go first.
pub const MAX_SEEN_PER_INVITE: usize = 1_024;
/// Reads of the card: every opener of the link, preview bots included.
/// The card lives the whole week an invite may last.
pub const CARD_MAX_READS: u16 = 64;
pub const CARD_TTL_HOURS: u16 = 168;

const ADMIN_DOMAIN: &[u8] = b"qxp/group-invite/admin/v1";
const LINK_DOMAIN: &[u8] = b"qxp/group-invite/link/v1";
const REQUEST_INFO: &[u8] = b"qxp/join-request/v1";
const REPLY_DOMAIN: &[u8] = b"qxp/join-reply/v1";
const OBJECT_REF_LEN: usize = 32 * 4 + 1;
const REPLY_ACCEPTED: u8 = 1;
const REPLY_DENIED: u8 = 2;

/// Why an invite, a request or a reply was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum InviteFault {
    #[error("malformed")]
    Malformed,
    #[error("authentication failed")]
    AuthFailed,
    #[error("not a request label of a live invite")]
    UnknownLabel,
    #[error("invite revoked")]
    Revoked,
    #[error("invite expired")]
    Expired,
    #[error("invite used up")]
    UsedUp,
    #[error("request already seen")]
    Replayed,
    #[error("the Welcome is for another group")]
    WrongGroup,
    #[error("too many invites")]
    TooMany,
    /// Written by a later version of the app, or for a kind of room this one
    /// does not know.
    #[error("newer version")]
    Unsupported,
}

impl From<InviteFault> for CoreError {
    fn from(f: InviteFault) -> Self {
        match f {
            InviteFault::AuthFailed => Self::AuthFailed,
            InviteFault::Expired | InviteFault::Revoked | InviteFault::UsedUp => Self::NotFound,
            InviteFault::TooMany => Self::TooLarge,
            InviteFault::Unsupported => Self::Unsupported,
            _ => Self::Invalid,
        }
    }
}

/// Requests refused by this device, by cause (memory only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InviteDrops {
    pub malformed: u64,
    pub auth_failed: u64,
    pub unknown_label: u64,
    pub revoked: u64,
    pub expired: u64,
    pub used_up: u64,
    pub replayed: u64,
}

impl InviteDrops {
    fn count(&mut self, fault: InviteFault) {
        let slot = match fault {
            InviteFault::Malformed | InviteFault::WrongGroup | InviteFault::TooMany | InviteFault::Unsupported => &mut self.malformed,
            InviteFault::AuthFailed => &mut self.auth_failed,
            InviteFault::UnknownLabel => &mut self.unknown_label,
            InviteFault::Revoked => &mut self.revoked,
            InviteFault::Expired => &mut self.expired,
            InviteFault::UsedUp => &mut self.used_up,
            InviteFault::Replayed => &mut self.replayed,
        };
        *slot += 1;
    }
}

/// What the link secret derives.
pub struct LinkKeys {
    pub object: ObjectKeys,
    /// Label keys of the requests: a joiner deposits under a slot label of
    /// them, the admins watch one entry per slot.
    pub request: EpochKeys,
}

impl LinkKeys {
    pub fn derive(link: &[u8; 32]) -> Result<Self> {
        let derive = |purpose: &[u8]| kdf::hkdf::<32>(link, LINK_DOMAIN, purpose);
        Ok(Self {
            object: ObjectKeys {
                id: derive(b"card-id")?,
                read_cap: derive(b"card-read-cap")?,
                delete_cap: derive(b"card-delete-cap")?,
                key: derive(b"card-key")?,
            },
            request: EpochKeys::from_secrets(0, Class::Small, derive(b"request-bucket")?, derive(b"request-mac")?, derive(b"request-envelope")?),
        })
    }
}

/// What the admin secret derives.
struct AdminKeys {
    id: InviteId,
    link: Zeroizing<[u8; 32]>,
    request_secret: <XWing as hpke::Kem>::PrivateKey,
    request_public: [u8; XWING_PK_LEN],
}

impl AdminKeys {
    fn derive(secret: &InviteSecret) -> Result<Self> {
        let derive = |purpose: &[u8]| kdf::hkdf::<32>(secret.as_bytes(), ADMIN_DOMAIN, purpose);
        let id: [u8; 32] = derive(b"invite-id")?;
        let seed = Zeroizing::new(derive(b"request-key")?);
        let (request_secret, public) = XWing::derive_keypair(&seed[..]);
        let request_public = public.to_bytes().as_slice().try_into().map_err(|_| CoreError::Invalid)?;
        Ok(Self {
            id: InviteId::from_slice(&id[..16])?,
            link: Zeroizing::new(derive(b"link")?),
            request_secret,
            request_public,
        })
    }
}

/// The invite card a link opens: what a joiner sees before asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteCard {
    pub group_id: [u8; 32],
    pub kind: GroupKind,
    pub approval: bool,
    pub expires_day: u32,
    /// 0: unlimited.
    pub uses: u16,
    /// Devices that may open requests: the reads a KeyPackage object asks.
    pub approvers: u16,
    pub request_public: [u8; XWING_PK_LEN],
    pub title: String,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], InviteFault> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(InviteFault::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> std::result::Result<u8, InviteFault> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> std::result::Result<u16, InviteFault> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> std::result::Result<u32, InviteFault> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn array<const N: usize>(&mut self) -> std::result::Result<[u8; N], InviteFault> {
        self.take(N)?.try_into().map_err(|_| InviteFault::Malformed)
    }

    fn name(&mut self) -> std::result::Result<String, InviteFault> {
        let len = usize::from(self.u8()?);
        if len > MAX_NAME_BYTES {
            return Err(InviteFault::Malformed);
        }
        let name = std::str::from_utf8(self.take(len)?).map_err(|_| InviteFault::Malformed)?;
        Ok(name.to_owned())
    }

    fn end(&self) -> std::result::Result<(), InviteFault> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(InviteFault::Malformed)
        }
    }
}

fn push_name(out: &mut Vec<u8>, name: &str) -> Result<()> {
    if name.len() > MAX_NAME_BYTES {
        return Err(CoreError::TooLarge);
    }
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    Ok(())
}

const fn kind_byte(kind: GroupKind) -> u8 {
    match kind {
        GroupKind::Classic => 1,
        GroupKind::Community => 2,
        GroupKind::KerRoom => 3,
    }
}

/// The kind of room written as `byte`, if this version knows it.
pub(crate) const fn kind_of(byte: u8) -> Option<GroupKind> {
    match byte {
        1 => Some(GroupKind::Classic),
        2 => Some(GroupKind::Community),
        3 => Some(GroupKind::KerRoom),
        _ => None,
    }
}

/// What a version or a kind this one does not know means: 0 was never
/// written, a higher one is of a later version.
const fn unknown(byte: u8) -> InviteFault {
    if byte == 0 { InviteFault::Malformed } else { InviteFault::Unsupported }
}

impl InviteCard {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(48 + XWING_PK_LEN + self.title.len());
        out.push(CARD_VERSION);
        out.extend_from_slice(&self.group_id);
        out.push(kind_byte(self.kind));
        out.push(u8::from(self.approval));
        out.extend_from_slice(&self.expires_day.to_be_bytes());
        out.extend_from_slice(&self.uses.to_be_bytes());
        out.extend_from_slice(&self.approvers.to_be_bytes());
        out.extend_from_slice(&self.request_public);
        push_name(&mut out, &self.title)?;
        Ok(out)
    }

    /// # Errors
    /// `Unsupported` for a later version or kind of room, `Malformed` for
    /// anything else but the one canonical encoding.
    pub fn decode(bytes: &[u8]) -> std::result::Result<Self, InviteFault> {
        let mut r = Reader(bytes);
        match r.u8()? {
            CARD_VERSION => {}
            other => return Err(unknown(other)),
        }
        let group_id = r.array()?;
        let kind = r.u8()?;
        let kind = kind_of(kind).ok_or(unknown(kind))?;
        let approval = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(InviteFault::Malformed),
        };
        let expires_day = r.u32()?;
        let uses = r.u16()?;
        let approvers = r.u16()?;
        let request_public = r.array()?;
        let title = r.name()?;
        r.end()?;
        if approvers == 0 {
            return Err(InviteFault::Malformed);
        }
        Ok(Self { group_id, kind, approval, expires_day, uses, approvers, request_public, title })
    }

    /// Opens the card object of `link` fetched from the Poste and checks
    /// it is still valid `today`.
    ///
    /// # Errors
    /// `AuthFailed` for an object not sealed under the link (forged or
    /// altered), `Malformed`, `Expired`.
    pub fn open(link: &[u8; 32], class: u8, content: &[u8], today: u32) -> std::result::Result<Self, InviteFault> {
        let keys = LinkKeys::derive(link).map_err(|_| InviteFault::Malformed)?;
        let plain = open_invite_object(&keys.object, class, content).map_err(|_| InviteFault::AuthFailed)?;
        let card = Self::decode(&plain)?;
        if today > card.expires_day {
            return Err(InviteFault::Expired);
        }
        Ok(card)
    }
}

/// A join request as an admin reads it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    pub nonce: [u8; 32],
    /// The joiner's KeyPackage, a sealed object.
    pub key_package: ObjectRef,
    pub display_name: String,
}

impl JoinRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(1 + 32 + OBJECT_REF_LEN + 1 + self.display_name.len());
        out.push(REQUEST_VERSION);
        out.extend_from_slice(&self.nonce);
        let kp = &self.key_package;
        out.extend_from_slice(&kp.id);
        out.extend_from_slice(&kp.read_cap);
        out.extend_from_slice(&kp.key);
        out.push(kp.class);
        out.extend_from_slice(&kp.digest);
        push_name(&mut out, &self.display_name)?;
        Ok(out)
    }

    /// # Errors
    /// `Unsupported` for a later version, `Malformed` for anything else but the
    /// one canonical encoding.
    pub fn decode(bytes: &[u8]) -> std::result::Result<Self, InviteFault> {
        let mut r = Reader(bytes);
        match r.u8()? {
            REQUEST_VERSION => {}
            other => return Err(unknown(other)),
        }
        let nonce = r.array()?;
        let key_package = ObjectRef { id: r.array()?, read_cap: r.array()?, key: r.array()?, class: r.u8()?, digest: r.array()? };
        let display_name = r.name()?;
        r.end()?;
        Ok(Self { nonce, key_package, display_name })
    }

    /// Seals this request to the invite of `card` under a request label
    /// of slot `at`.
    pub fn seal(&self, link: &[u8; 32], card: &InviteCard, at: LabelAt<'_>) -> Result<OutgoingDeposit> {
        Self::seal_encoded(&Zeroizing::new(self.encode()?), link, card, at)
    }

    pub(crate) fn seal_encoded(plain: &[u8], link: &[u8; 32], card: &InviteCard, at: LabelAt<'_>) -> Result<OutgoingDeposit> {
        let keys = LinkKeys::derive(link)?;
        let label = keys.request.make_label(at.slot, at.params.tag_bits(at.slot, keys.request.class))?;
        let pk = <XWing as hpke::Kem>::PublicKey::from_bytes(&card.request_public).map_err(|_| CoreError::Invalid)?;
        let info = [REQUEST_INFO, &label].concat();
        let (enc, mut ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Base, &pk, &info).map_err(|_| CoreError::Invalid)?;
        let ct = ctx.seal(plain, &label).map_err(|_| CoreError::Invalid)?;
        let mut boxed = enc.to_bytes().to_vec();
        boxed.extend_from_slice(&ct);
        Ok(OutgoingDeposit { label: Label::from_bytes(label), envelope: seal_envelope(&*keys.request.envelope_key(&label)?, &label, &boxed)? })
    }
}

/// What an admin answers to a request.
// One reply at a time, decoded and consumed at once: boxing buys nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinReply {
    /// The Welcome, the tree and the snapshot of the epoch the joiner
    /// enters, and the group's title.
    Accepted { welcome: Carried, tree: Carried, snapshot: Carried, title: String },
    Denied,
}

fn carried_fault(e: bundle::BundleError) -> InviteFault {
    if e == bundle::BundleError::UnsupportedVersion { InviteFault::Unsupported } else { InviteFault::Malformed }
}

/// Label keys of the reply to the request of `nonce`.
fn reply_keys(nonce: &[u8; 32]) -> Result<EpochKeys> {
    let derive = |purpose: &[u8]| kdf::hkdf::<32>(nonce, REPLY_DOMAIN, purpose);
    Ok(EpochKeys::from_secrets(0, Class::Small, derive(b"bucket")?, derive(b"mac")?, derive(b"key")?))
}

impl JoinReply {
    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            Self::Accepted { welcome, tree, snapshot, title } => {
                let mut out = vec![REPLY_VERSION, REPLY_ACCEPTED];
                for carried in [welcome.encode(), tree.encode(), snapshot.encode()] {
                    out.extend_from_slice(&u16::try_from(carried.len()).map_err(|_| CoreError::TooLarge)?.to_be_bytes());
                    out.extend_from_slice(&carried);
                }
                push_name(&mut out, title)?;
                Ok(out)
            }
            Self::Denied => Ok(vec![REPLY_VERSION, REPLY_DENIED]),
        }
    }

    /// # Errors
    /// `Unsupported` for a later version or answer, `Malformed` for anything
    /// else but the one canonical encoding.
    pub fn decode(bytes: &[u8]) -> std::result::Result<Self, InviteFault> {
        let mut r = Reader(bytes);
        match r.u8()? {
            REPLY_VERSION => {}
            other => return Err(unknown(other)),
        }
        match r.u8()? {
            REPLY_ACCEPTED => {
                let len = usize::from(r.u16()?);
                let welcome = Carried::decode(r.take(len)?).map_err(carried_fault)?;
                let len = usize::from(r.u16()?);
                let tree = Carried::decode(r.take(len)?).map_err(carried_fault)?;
                let len = usize::from(r.u16()?);
                let snapshot = Carried::decode(r.take(len)?).map_err(carried_fault)?;
                let title = r.name()?;
                r.end()?;
                Ok(Self::Accepted { welcome, tree, snapshot, title })
            }
            REPLY_DENIED => {
                r.end()?;
                Ok(Self::Denied)
            }
            other => Err(unknown(other)),
        }
    }

    /// The reply deposit for the request of `nonce`, under a label of
    /// slot `at`.
    pub fn seal(&self, nonce: &[u8; 32], at: LabelAt<'_>) -> Result<OutgoingDeposit> {
        Self::seal_encoded(&self.encode()?, nonce, at)
    }

    pub(crate) fn seal_encoded(plain: &[u8], nonce: &[u8; 32], at: LabelAt<'_>) -> Result<OutgoingDeposit> {
        let keys = reply_keys(nonce)?;
        let label = keys.make_label(at.slot, at.params.tag_bits(at.slot, keys.class))?;
        Ok(OutgoingDeposit { label: Label::from_bytes(label), envelope: seal_envelope(&*keys.envelope_key(&label)?, &label, plain)? })
    }

    pub fn open(nonce: &[u8; 32], label: &Label, envelope: &[u8]) -> std::result::Result<Self, InviteFault> {
        let keys = reply_keys(nonce).map_err(|_| InviteFault::Malformed)?;
        let label = *label.as_bytes();
        if !keys.matches(&label) {
            return Err(InviteFault::UnknownLabel);
        }
        let key = keys.envelope_key(&label).map_err(|_| InviteFault::Malformed)?;
        let plain = open_envelope(&key, &label, envelope).map_err(|_| InviteFault::AuthFailed)?;
        Self::decode(&plain)
    }
}

/// A joiner's pending request: what it needs to read the reply.
#[derive(Clone, Serialize, Deserialize)]
pub struct JoinTicket {
    pub group_id: [u8; 32],
    pub nonce: [u8; 32],
}

impl JoinTicket {
    /// Label keys of the reply to watch.
    #[must_use]
    pub fn reply_keys(&self) -> Option<EpochKeys> {
        reply_keys(&self.nonce).ok()
    }
}

impl Drop for JoinTicket {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.nonce);
    }
}

/// Builds the request of a joiner whose KeyPackage object is `key_package`.
pub fn join_request(card: &InviteCard, key_package: ObjectRef, display_name: &str) -> Result<(JoinRequest, JoinTicket)> {
    let nonce: [u8; 32] = kdf::random()?;
    let request = JoinRequest { nonce, key_package, display_name: display_name.to_owned() };
    Ok((request, JoinTicket { group_id: card.group_id, nonce }))
}

/// One invite held by an admin device.
#[derive(Clone, Serialize, Deserialize)]
pub struct HeldInvite {
    secret: InviteSecret,
    pub expires_day: u32,
    pub uses: u16,
    pub used: u16,
    pub approval: bool,
    pub revoked: bool,
    seen: Vec<[u8; 32]>,
}

/// A request that passed every check, waiting for a decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedRequest {
    pub invite: InviteId,
    pub approval: bool,
    pub request: JoinRequest,
}

/// The invites of one group on one admin device.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct InviteDesk {
    invites: Vec<HeldInvite>,
    /// Opened requests waiting for an admin's decision.
    pending: Vec<OpenedRequest>,
    /// Requests of the joiners of our pending add commit, in the order of
    /// its KeyPackages: each gets a reply once the commit is ordered.
    replies: Vec<OpenedRequest>,
    #[serde(skip)]
    drops: InviteDrops,
}

/// A new invite: the link secret for the URL, the card to put on the
/// Poste, and the admin secret to share with the other admins.
pub struct NewInvite {
    pub id: InviteId,
    pub secret: InviteSecret,
    pub link: Zeroizing<[u8; 32]>,
    pub card: SealedObject,
}

/// Options of a new invite.
#[derive(Clone, Debug)]
pub struct InviteOptions {
    pub title: String,
    pub uses: u16,
    pub approval: bool,
    pub days: u32,
    pub approvers: u16,
}

impl InviteDesk {
    #[must_use]
    pub fn drops(&self) -> InviteDrops {
        self.drops
    }

    #[must_use]
    pub fn invites(&self) -> &[HeldInvite] {
        &self.invites
    }

    /// Creates an invite to `group_id` valid from `today` for `days`.
    pub fn create(&mut self, group_id: [u8; 32], kind: GroupKind, options: &InviteOptions, today: u32) -> Result<NewInvite> {
        self.forget_dead(today);
        if self.invites.len() >= MAX_INVITES {
            return Err(InviteFault::TooMany.into());
        }
        if !(1..=MAX_INVITE_DAYS).contains(&options.days) || options.approvers == 0 {
            return Err(CoreError::Invalid);
        }
        let secret = InviteSecret::from_bytes(kdf::random()?);
        let admin = AdminKeys::derive(&secret)?;
        let expires_day = today + options.days - 1;
        let card = InviteCard {
            group_id,
            kind,
            approval: options.approval,
            expires_day,
            uses: options.uses,
            approvers: options.approvers,
            request_public: admin.request_public,
            title: options.title.clone(),
        };
        let keys = LinkKeys::derive(&admin.link)?;
        let card = seal_object_with(&keys.object, &card.encode()?)?;
        self.invites.push(HeldInvite { secret, expires_day, uses: options.uses, used: 0, approval: options.approval, revoked: false, seen: Vec::new() });
        Ok(NewInvite { id: admin.id, secret, link: admin.link, card })
    }

    /// Takes an invite another admin created (from its `InviteCreated`).
    pub fn adopt(&mut self, secret: InviteSecret, uses: u16, approval: bool, expires_day: Day, today: u32) -> Result<InviteId> {
        let id = AdminKeys::derive(&secret)?.id;
        if self.find(id).is_some() {
            return Ok(id);
        }
        self.forget_dead(today);
        if self.invites.len() >= MAX_INVITES {
            return Err(InviteFault::TooMany.into());
        }
        self.invites.push(HeldInvite { secret, expires_day: expires_day.0, uses, used: 0, approval, revoked: false, seen: Vec::new() });
        Ok(id)
    }

    fn find(&self, id: InviteId) -> Option<usize> {
        self.invites.iter().position(|i| AdminKeys::derive(&i.secret).is_ok_and(|k| k.id == id))
    }

    pub(crate) fn count(&mut self, fault: InviteFault) {
        self.drops.count(fault);
    }

    /// Invites still open on `today`: not revoked, expired or used up, as
    /// (id, uses (0: unlimited), used, approval, last day).
    #[must_use]
    pub fn live(&self, today: u32) -> Vec<(InviteId, u16, u16, bool, u32)> {
        self.invites
            .iter()
            .filter(|i| !i.revoked && today <= i.expires_day && (i.uses == 0 || i.used < i.uses))
            .filter_map(|i| AdminKeys::derive(&i.secret).ok().map(|k| (k.id, i.uses, i.used, i.approval, i.expires_day)))
            .collect()
    }

    fn forget_dead(&mut self, today: u32) {
        self.invites.retain(|i| !i.revoked && today <= i.expires_day);
    }

    /// Revokes an invite: no request is accepted any more, held ones are
    /// dropped. Returns the card's object id and delete capability.
    pub fn revoke(&mut self, id: InviteId) -> Result<([u8; 32], [u8; 32])> {
        let i = self.find(id).ok_or(CoreError::NotFound)?;
        self.invites[i].revoked = true;
        self.pending.retain(|p| p.invite != id);
        let link = AdminKeys::derive(&self.invites[i].secret)?.link;
        let object = LinkKeys::derive(&link)?.object;
        Ok((object.id, object.delete_cap))
    }

    /// Request keys to watch, one per invite until the day after it
    /// expires (revoked and expired invites stay watched, so that their
    /// requests are refused and counted, not lost).
    #[must_use]
    pub fn keys_to_watch(&self, today: u32) -> Vec<EpochKeys> {
        self.invites
            .iter()
            .filter(|i| today <= i.expires_day.saturating_add(1))
            .filter_map(|i| AdminKeys::derive(&i.secret).ok())
            .filter_map(|admin| LinkKeys::derive(&admin.link).ok())
            .map(|k| k.request)
            .collect()
    }

    /// Opens a request deposited under `label`. Every refusal is counted.
    pub fn open(&mut self, label: &Label, envelope: &[u8], today: u32) -> std::result::Result<OpenedRequest, InviteFault> {
        let outcome = self.open_checked(label, envelope, today);
        if let Err(fault) = outcome {
            self.drops.count(fault);
        }
        outcome
    }

    fn open_checked(&mut self, label: &Label, envelope: &[u8], today: u32) -> std::result::Result<OpenedRequest, InviteFault> {
        let label = *label.as_bytes();
        let mut found = None;
        for (i, invite) in self.invites.iter().enumerate() {
            let admin = AdminKeys::derive(&invite.secret).map_err(|_| InviteFault::Malformed)?;
            let keys = LinkKeys::derive(&admin.link).map_err(|_| InviteFault::Malformed)?;
            if keys.request.matches(&label) {
                found = Some((i, admin, keys));
                break;
            }
        }
        let (i, admin, keys) = found.ok_or(InviteFault::UnknownLabel)?;
        let key = keys.request.envelope_key(&label).map_err(|_| InviteFault::Malformed)?;
        let boxed = open_envelope(&key, &label, envelope).map_err(|_| InviteFault::AuthFailed)?;
        let (enc, ct) = boxed.split_at_checked(XWING_ENC_LEN).ok_or(InviteFault::Malformed)?;
        let enc = <XWing as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| InviteFault::Malformed)?;
        let info = [REQUEST_INFO, &label].concat();
        let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeR::Base, &admin.request_secret, &enc, &info)
            .map_err(|_| InviteFault::AuthFailed)?;
        let plain = Zeroizing::new(ctx.open(ct, &label).map_err(|_| InviteFault::AuthFailed)?);
        let invite = &mut self.invites[i];
        if invite.revoked {
            return Err(InviteFault::Revoked);
        }
        if today > invite.expires_day {
            return Err(InviteFault::Expired);
        }
        let used_up = invite.uses != 0 && invite.used >= invite.uses;
        // A link that no longer lets anyone in cannot ask for an update.
        let request = JoinRequest::decode(&plain).map_err(|fault| if used_up { InviteFault::UsedUp } else { fault })?;
        if invite.seen.contains(&request.nonce) {
            return Err(InviteFault::Replayed);
        }
        if used_up {
            return Err(InviteFault::UsedUp);
        }
        if invite.seen.len() >= MAX_SEEN_PER_INVITE {
            invite.seen.remove(0);
        }
        invite.seen.push(request.nonce);
        Ok(OpenedRequest { invite: admin.id, approval: invite.approval, request })
    }

    /// Requests waiting for a decision.
    #[must_use]
    pub fn pending(&self) -> &[OpenedRequest] {
        &self.pending
    }

    /// Keeps an opened request for a decision.
    pub fn hold(&mut self, request: OpenedRequest) -> std::result::Result<(), InviteFault> {
        if self.pending.iter().any(|p| p.request.nonce == request.request.nonce) {
            return Ok(());
        }
        if self.pending.len() >= MAX_PENDING_REQUESTS {
            self.drops.count(InviteFault::UsedUp);
            return Err(InviteFault::UsedUp);
        }
        self.pending.push(request);
        Ok(())
    }

    /// Takes a held request out (decided).
    pub fn take(&mut self, nonce: &[u8; 32]) -> Option<OpenedRequest> {
        let i = self.pending.iter().position(|p| &p.request.nonce == nonce)?;
        Some(self.pending.remove(i))
    }

    /// The joiners of our pending add commit.
    pub fn await_replies(&mut self, requests: Vec<OpenedRequest>) {
        self.replies = requests;
    }

    /// Takes the joiners of our ordered add commit.
    pub fn take_replies(&mut self) -> Vec<OpenedRequest> {
        std::mem::take(&mut self.replies)
    }

    /// Our add commit lost to another one: its requests wait again and
    /// their uses are given back.
    pub fn requeue(&mut self) {
        for request in std::mem::take(&mut self.replies) {
            if let Some(i) = self.find(request.invite) {
                self.invites[i].used = self.invites[i].used.saturating_sub(1);
            }
            if self.pending.len() < MAX_PENDING_REQUESTS {
                self.pending.push(request);
            }
        }
    }

    /// Counts one use of `invite`: call when the commit adding the request's
    /// device is built. A use beyond the limit is refused.
    pub fn accept(&mut self, invite: InviteId, today: u32) -> std::result::Result<(), InviteFault> {
        let outcome = self.accept_checked(invite, today);
        if let Err(fault) = outcome {
            self.drops.count(fault);
        }
        outcome
    }

    fn accept_checked(&mut self, invite: InviteId, today: u32) -> std::result::Result<(), InviteFault> {
        let i = self.find(invite).ok_or(InviteFault::UnknownLabel)?;
        let invite = &mut self.invites[i];
        if invite.revoked {
            return Err(InviteFault::Revoked);
        }
        if today > invite.expires_day {
            return Err(InviteFault::Expired);
        }
        if invite.uses != 0 && invite.used >= invite.uses {
            return Err(InviteFault::UsedUp);
        }
        invite.used += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::envelope::seal_object;
    use crate::label::{SlotParams, PROVISIONAL_SLOT_SETTINGS};

    const TODAY: u32 = 20_400;
    static PARAMS: std::sync::LazyLock<SlotParams> = std::sync::LazyLock::new(|| SlotParams::new(PROVISIONAL_SLOT_SETTINGS).unwrap());

    fn at() -> LabelAt<'static> {
        LabelAt { params: &PARAMS, slot: 7, accepts: 1 }
    }

    fn options(uses: u16) -> InviteOptions {
        InviteOptions { title: "Climbing".into(), uses, approval: true, days: 2, approvers: 2 }
    }

    fn kp_ref() -> ObjectRef {
        seal_object(b"key package").unwrap().reference
    }

    fn card_of(invite: &NewInvite) -> InviteCard {
        InviteCard::open(&invite.link, invite.card.reference.class, &invite.card.content, TODAY).unwrap()
    }

    #[test]
    fn a_request_opens_once_and_a_use_counts_on_acceptance_only() {
        let mut desk = InviteDesk::default();
        let invite = desk.create([7; 32], GroupKind::Community, &options(1), TODAY).unwrap();
        // Reading the card ten times (link previews) uses nothing.
        for _ in 0..10 {
            assert_eq!(card_of(&invite).title, "Climbing");
        }
        let card = card_of(&invite);
        assert_eq!((card.group_id, card.uses, card.expires_day), ([7; 32], 1, TODAY + 1));
        let (request, ticket) = join_request(&card, kp_ref(), "Bea").unwrap();
        let deposit = request.seal(&invite.link, &card, at()).unwrap();
        assert!(desk.keys_to_watch(TODAY).iter().any(|k| k.matches(deposit.label.as_bytes())));
        let opened = desk.open(&deposit.label, &deposit.envelope, TODAY).unwrap();
        assert_eq!((opened.invite, &opened.request), (invite.id, &request));
        assert_eq!(desk.open(&deposit.label, &deposit.envelope, TODAY), Err(InviteFault::Replayed));
        assert_eq!(desk.invites()[0].used, 0);
        desk.accept(invite.id, TODAY).unwrap();
        // The only use is gone: a second person's request is refused.
        let (other, _) = join_request(&card, kp_ref(), "Cy").unwrap();
        let deposit = other.seal(&invite.link, &card, at()).unwrap();
        assert_eq!(desk.open(&deposit.label, &deposit.envelope, TODAY), Err(InviteFault::UsedUp));
        assert_eq!((desk.drops().replayed, desk.drops().used_up), (1, 1));
        // The reply reaches the ticket's label only.
        let reply = JoinReply::Denied.seal(&ticket.nonce, at()).unwrap();
        assert!(ticket.reply_keys().unwrap().matches(reply.label.as_bytes()));
        assert_eq!(JoinReply::open(&ticket.nonce, &reply.label, &reply.envelope), Ok(JoinReply::Denied));
        assert_eq!(JoinReply::open(&[0; 32], &reply.label, &reply.envelope), Err(InviteFault::UnknownLabel));
    }

    #[test]
    fn forged_expired_revoked_and_misdirected_requests_are_refused() {
        let mut desk = InviteDesk::default();
        let a = desk.create([7; 32], GroupKind::Community, &options(0), TODAY).unwrap();
        let b = desk.create([7; 32], GroupKind::Community, &options(0), TODAY).unwrap();
        let card_a = card_of(&a);
        // A forged card: one flipped byte, or a card sealed under another
        // link.
        let mut content = a.card.content.clone();
        content[40] ^= 1;
        assert_eq!(InviteCard::open(&a.link, a.card.reference.class, &content, TODAY), Err(InviteFault::AuthFailed));
        assert_eq!(InviteCard::open(&b.link, a.card.reference.class, &a.card.content, TODAY), Err(InviteFault::AuthFailed));
        // A link holder seals a request to its own key under invite A's
        // label: it does not open.
        let mut forged = card_a.clone();
        forged.request_public = card_of(&b).request_public;
        let (request, _) = join_request(&forged, kp_ref(), "Mallory").unwrap();
        let deposit = request.seal(&a.link, &forged, at()).unwrap();
        assert_eq!(desk.open(&deposit.label, &deposit.envelope, TODAY), Err(InviteFault::AuthFailed));
        // Expired: the joiner sees it on the card, the admin on the request.
        assert_eq!(InviteCard::open(&a.link, a.card.reference.class, &a.card.content, TODAY + 2), Err(InviteFault::Expired));
        let (late, _) = join_request(&card_a, kp_ref(), "Late").unwrap();
        let deposit = late.seal(&a.link, &card_a, at()).unwrap();
        assert_eq!(desk.open(&deposit.label, &deposit.envelope, TODAY + 2), Err(InviteFault::Expired));
        // Revoked.
        let object = LinkKeys::derive(&a.link).unwrap().object;
        assert_eq!(desk.revoke(a.id).unwrap(), (object.id, object.delete_cap));
        let (r, _) = join_request(&card_a, kp_ref(), "Ro").unwrap();
        let deposit = r.seal(&a.link, &card_a, at()).unwrap();
        assert_eq!(desk.open(&deposit.label, &deposit.envelope, TODAY), Err(InviteFault::Revoked));
        assert_eq!(desk.accept(a.id, TODAY), Err(InviteFault::Revoked));
        // Unknown label and garbage under a real label.
        assert_eq!(desk.open(&Label::from_bytes([9; 32]), &deposit.envelope, TODAY), Err(InviteFault::UnknownLabel));
        let b_keys = LinkKeys::derive(&b.link).unwrap().request;
        let label = Label::from_bytes(b_keys.make_label(7, PARAMS.tag_bits(7, b_keys.class)).unwrap());
        assert_eq!(desk.open(&label, &deposit.envelope, TODAY), Err(InviteFault::AuthFailed));
        let d = desk.drops();
        assert_eq!((d.auth_failed, d.expired, d.revoked, d.unknown_label), (2, 1, 2, 1));
    }

    #[test]
    fn an_adopted_invite_opens_the_same_requests() {
        let mut first = InviteDesk::default();
        let invite = first.create([7; 32], GroupKind::Classic, &options(5), TODAY).unwrap();
        let mut second = InviteDesk::default();
        let id = second.adopt(invite.secret, 5, true, Day(TODAY + 1), TODAY).unwrap();
        assert_eq!(id, invite.id);
        let card = card_of(&invite);
        let (request, _) = join_request(&card, kp_ref(), "Dee").unwrap();
        let deposit = request.seal(&invite.link, &card, at()).unwrap();
        assert_eq!(second.open(&deposit.label, &deposit.envelope, TODAY).unwrap().request, request);
    }

    #[test]
    fn a_newer_version_is_told_apart_from_a_broken_one() {
        let mut desk = InviteDesk::default();
        let invite = desk.create([7; 32], GroupKind::Community, &options(1), TODAY).unwrap();
        let card = card_of(&invite);
        let keys = LinkKeys::derive(&invite.link).unwrap();
        let mut deposits = Vec::new();
        for (version, fault) in [(0, InviteFault::Malformed), (2, InviteFault::Unsupported), (255, InviteFault::Unsupported)] {
            // What a later version puts after its version byte is unknown.
            let bytes = [version, 9, 9];
            let object = seal_object_with(&keys.object, &bytes).unwrap();
            assert_eq!(InviteCard::open(&invite.link, object.reference.class, &object.content, TODAY), Err(fault));
            let deposit = JoinRequest::seal_encoded(&bytes, &invite.link, &card, at()).unwrap();
            assert_eq!(desk.open(&deposit.label, &deposit.envelope, TODAY), Err(fault));
            assert_eq!(desk.open(&deposit.label, &deposit.envelope, TODAY + 2), Err(InviteFault::Expired));
            let reply = JoinReply::seal_encoded(&bytes, &[5; 32], at()).unwrap();
            assert_eq!(JoinReply::open(&[5; 32], &reply.label, &reply.envelope), Err(fault));
            deposits.push(deposit);
        }
        assert_eq!((desk.drops().malformed, desk.drops().expired), (3, 3));
        // Who holds a spent or revoked link cannot raise the notice.
        desk.accept(invite.id, TODAY).unwrap();
        for deposit in &deposits {
            assert_eq!(desk.open(&deposit.label, &deposit.envelope, TODAY), Err(InviteFault::UsedUp));
        }
        desk.revoke(invite.id).unwrap();
        for deposit in &deposits {
            assert_eq!(desk.open(&deposit.label, &deposit.envelope, TODAY), Err(InviteFault::Revoked));
        }
    }

    #[test]
    fn encodings_are_canonical() {
        let card = InviteCard {
            group_id: [1; 32],
            kind: GroupKind::Classic,
            approval: false,
            expires_day: 9,
            uses: 25,
            approvers: 3,
            request_public: [2; XWING_PK_LEN],
            title: "t".into(),
        };
        let bytes = card.encode().unwrap();
        assert_eq!(InviteCard::decode(&bytes), Ok(card.clone()));
        for bad in [&[&bytes[..], &[0]].concat()[..], &bytes[..bytes.len() - 1]] {
            assert_eq!(InviteCard::decode(bad), Err(InviteFault::Malformed));
        }
        let mut bad = bytes.clone();
        bad[34] = 2;
        assert_eq!(InviteCard::decode(&bad), Err(InviteFault::Malformed));
        // A card of a later version, or for a later kind of room, is not a
        // broken link: the person is told to update.
        for (at, value, fault) in [(0, 2, InviteFault::Unsupported), (0, 0, InviteFault::Malformed), (33, 4, InviteFault::Unsupported), (33, 0, InviteFault::Malformed)] {
            let mut card = bytes.clone();
            card[at] = value;
            assert_eq!(InviteCard::decode(&card), Err(fault), "byte {at} = {value}");
        }
        assert_eq!(CoreError::from(InviteFault::Unsupported), CoreError::Unsupported);
        let request = JoinRequest { nonce: [3; 32], key_package: kp_ref(), display_name: "é".into() };
        let bytes = request.encode().unwrap();
        assert_eq!(JoinRequest::decode(&bytes), Ok(request));
        assert_eq!(JoinRequest::decode(&bytes[..bytes.len() - 1]), Err(InviteFault::Malformed));
        assert_eq!(JoinReply::decode(&[REPLY_VERSION, REPLY_DENIED, 0]), Err(InviteFault::Malformed));
        assert_eq!(JoinReply::Denied.encode().unwrap(), [1, 2]);
        // The same for a request and a reply, or a later kind of answer.
        for (value, fault) in [(2, InviteFault::Unsupported), (0, InviteFault::Malformed)] {
            assert_eq!(JoinRequest::decode(&[&[value], &bytes[1..]].concat()), Err(fault), "request {value}");
            assert_eq!(JoinReply::decode(&[value, REPLY_DENIED]), Err(fault), "reply {value}");
            assert_eq!(JoinReply::decode(&[REPLY_VERSION, if value == 2 { 3 } else { 0 }]), Err(fault), "answer {value}");
        }
    }
}

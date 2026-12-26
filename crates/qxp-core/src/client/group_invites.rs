//! Invite links, join requests, leaving and tree repair for the groups the
//! client holds ([`crate::group::invite`], [`crate::group::tree`]).
//!
//! - Admin side: the invite card goes on the Poste and the request labels
//!   of live invites join the watch set; a request of an invite without
//!   approval is accepted at once, the others once an admin decides.
//!   A request accepted when no join commit of the group was made in the
//!   last [`super::ClientConfig::join_batch_ms`] is committed at once; the
//!   ones accepted inside that window wait for its end and go in one
//!   commit. Once the feed orders it, each joiner gets a reply with its
//!   replica of the Welcome, the tree and the snapshot.
//! - Direct invitations: a member who may invite sends a contact, inside
//!   their one-to-one conversation, the link of a single-use invite without
//!   approval; the contact's client joins with it in its next maintenance
//!   run.
//! - Joiner side: the card is read, a KeyPackage object put, the request
//!   deposited; the reply label derives from the request nonce, itself
//!   derived from the per-group contact key the KeyPackage was made with,
//!   so a pending join needs no state beyond the one it already had.
//! - Leaves are committed by any member after a random 5 to 60 s; a member
//!   whose tree position makes it the one to repair a large subtree sends a
//!   self update after a delay that grows as the subtree shrinks (largest
//!   first, 5 min per level, random within the level).

use std::collections::HashMap;

use base64::Engine as _;

use super::groups::{conversation_of_group, group_error, HeldGroup};
use super::state::{ClientEvent, EpochRenewal, GroupOffer, NewerOffer};
use super::Client;
use crate::bundle::{self, BundleKind};
use crate::envelope::{open_object, seal_object};
use crate::feed::VerifiedItem;
use crate::group::invite::{kind_of, InviteCard, InviteFault, JoinReply, JoinRequest, LinkKeys, OpenedRequest, CARD_MAX_READS, CARD_TTL_HOURS, CARD_VERSION};
use crate::group::{GroupDevice, GroupError, LabelAt};
use crate::label::EpochKeys;
use crate::household::group::DeviceLeaf;
use crate::model::{Alarm, AppContent, ContentType, ConversationId, Day, GroupEvent, GroupKind, GroupLinkPreview, GroupLinkSecret, InviteId, InviteLinkView, JoinRequestView, Label, SentId};
use crate::{kdf, CoreError, Result};

/// Where a group link carries its secret.
const GROUP_LINK_MARK: &str = "group=";
/// A KeyPackage object lives as long as a request may wait.
const KEY_PACKAGE_TTL_HOURS: u16 = 168;
const LEAVE_DELAY_MS: (u64, u64) = (5_000, 60_000);
/// Repairs of the largest subtrees go first: one window of
/// [`UPDATE_WINDOW_MS`] per level below [`TOP_LEVEL`] (a 4 096-slot tree).
const UPDATE_WINDOW_MS: u64 = 5 * 60_000;
const TOP_LEVEL: u32 = 12;
/// An epoch that carried a message is renewed after a day, plus up to
/// 30 min so that the members do not all commit at once.
const MAX_EPOCH_AGE_MS: u64 = 24 * 3_600_000;
const EPOCH_UPDATE_JITTER_MS: u64 = 30 * 60_000;
/// Direct invitations dropped after this many failed joins.
const MAX_OFFER_FAILURES: u32 = 3;
const MAX_GROUP_OFFERS: usize = 64;
/// A direct invitation's invite: one use, no approval, a week.
const DIRECT_INVITE_DAYS: u32 = 7;

/// Timers of group duties, in memory: after a restart they are set again
/// from the group state (queued leaves, tree shape, held requests).
#[derive(Default)]
pub(crate) struct GroupDuties {
    leave_commit_at: HashMap<ConversationId, u64>,
    update_at: HashMap<ConversationId, u64>,
    /// End of the window after the last join commit: requests accepted
    /// before it go in one commit at that time.
    batch_at: HashMap<ConversationId, u64>,
    /// Members of each group at its last change, to see who joined.
    pub(super) members_seen: HashMap<ConversationId, usize>,
    /// Groups that grew while we show badges there: they go again.
    pub(super) badges_due: std::collections::HashSet<ConversationId>,
    /// Conversations already said to need an update.
    update_said: std::collections::HashSet<ConversationId>,
}

/// Whether this device should renew `epoch` now: it carried a message and
/// it has lasted a day since this device first saw it. The time is kept
/// in the state, so a restart does not start the day again.
fn epoch_update_due(renewals: &mut Vec<EpochRenewal>, conversation: ConversationId, epoch: u64, active: bool, now: u64, jitter: u64) -> bool {
    let fresh = EpochRenewal { conversation, epoch, due_ms: now + MAX_EPOCH_AGE_MS + jitter };
    match renewals.iter_mut().find(|r| r.conversation == conversation) {
        Some(r) if r.epoch == epoch => active && r.due_ms <= now,
        Some(r) => {
            *r = fresh;
            false
        }
        None => {
            renewals.push(fresh);
            false
        }
    }
}

fn encode_link(base: &str, link: &[u8; 32]) -> String {
    format!("{base}{GROUP_LINK_MARK}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(link))
}

/// Parses a group link or its bare secret.
pub fn decode_group_link(link: &str) -> Result<[u8; 32]> {
    let tail = link.rsplit(GROUP_LINK_MARK).next().unwrap_or(link).trim();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(tail)
        .map_err(|_| CoreError::Invalid)?
        .try_into()
        .map_err(|_| CoreError::Invalid)
}

/// The nonce of the request made with the per-group contact key
/// `contact_key`.
pub(super) fn join_nonce(contact_key: &[u8]) -> Result<[u8; 32]> {
    kdf::hkdf::<32>(contact_key, b"qxp/join-request/nonce/v1", b"nonce")
}

impl Client {
    /// Creates an invite link to a group: `uses` 0 for unlimited,
    /// `approval` to decide each request, valid `days` (1 to 7). The admin
    /// secret goes to the other members in an `InviteCreated` event, so
    /// that every device that may approve can open the requests.
    pub async fn create_group_invite(&mut self, conversation: ConversationId, uses: u16, approval: bool, days: u32) -> Result<String> {
        let today = self.today();
        let i = self.held_index(conversation)?;
        let title = self.held_groups[i].name.clone();
        let new = self.held_groups[i].device.create_invite(&title, uses, approval, days, today).map_err(group_error)?;
        if let Err(e) = self.object_put(&new.card, CARD_TTL_HOURS, CARD_MAX_READS).await {
            let i = self.held_index(conversation)?;
            self.held_groups[i].device.revoke_invite(new.id).map_err(group_error)?;
            return Err(e);
        }
        let event = GroupEvent::InviteCreated { invite_id: new.id, secret: new.secret, uses, approval, expires_day: Day(today + days - 1) };
        self.send_group_content(conversation, &AppContent::GroupEvent(event)).await?;
        self.refresh_group_labels();
        self.dirty = true;
        Ok(encode_link(&self.config.invite_base, &new.link))
    }

    /// Revokes an invite: its card is deleted and requests are refused.
    pub async fn revoke_group_invite(&mut self, conversation: ConversationId, invite: InviteId) -> Result<()> {
        let i = self.held_index(conversation)?;
        let (id, delete_cap) = self.held_groups[i].device.revoke_invite(invite).map_err(group_error)?;
        self.dirty = true;
        self.send_group_content(conversation, &AppContent::GroupEvent(GroupEvent::InviteRevoked { invite_id: invite })).await?;
        self.object_delete(&id, &delete_cap).await
    }

    async fn send_group_content(&mut self, conversation: ConversationId, content: &AppContent) -> Result<u64> {
        let now = self.now();
        let i = self.held_index(conversation)?;
        let (params, slot, accepts) = self.label_at();
        let Client { provider, held_groups, .. } = self;
        let at = LabelAt { params: &params, slot, accepts };
        let deposit = held_groups[i].device.encrypt(provider, content, SentId::draw()?, now, at).map_err(group_error)?;
        self.refresh_group_labels();
        self.deposit_group(&deposit).await
    }

    /// Asks to join the group of an invite link; returns the group's
    /// title. The group appears when an admin accepts (at once for an
    /// invite without approval).
    pub async fn join_group_by_link(&mut self, link: &str, display_name: &str) -> Result<String> {
        let secret = decode_group_link(link)?;
        let today = self.today();
        let keys = LinkKeys::derive(&secret)?;
        let (class, content) = self.object_get(&keys.object.id, &keys.object.read_cap).await?;
        let card = InviteCard::open(&secret, class, &content, today)?;
        joinable(card.kind)?;
        let display_name = super::messaging::sanitize_display_name(display_name);
        let kp = self.group_key_package(&card.group_id, &display_name)?;
        let contact_key = self.group_joins.last().map(|j| j.contact_key.clone()).ok_or(CoreError::State("pending join"))?;
        let sealed = seal_object(&kp)?;
        self.object_put(&sealed, KEY_PACKAGE_TTL_HOURS, card.approvers).await?;
        let request = JoinRequest { nonce: join_nonce(&contact_key)?, key_package: sealed.reference, display_name };
        let (params, slot, accepts) = self.label_at();
        let deposit = request.seal(&secret, &card, LabelAt { params: &params, slot, accepts })?;
        self.deposit_group(&deposit).await?;
        self.refresh_group_labels();
        Ok(card.title)
    }

    /// Our open invite links in a group, oldest first (an admin's own and
    /// those other admins shared). Empty for a member who holds none.
    pub fn group_invite_links(&self, conversation: ConversationId) -> Result<Vec<InviteLinkView>> {
        let today = self.today();
        let held = self.held(conversation)?;
        Ok(held
            .device
            .invites()
            .live(today)
            .into_iter()
            .map(|(invite, uses, used, approval, last)| InviteLinkView { invite, uses, used, approval, expires_day: Day(last) })
            .collect())
    }

    /// What the group of an invite link is, without asking to join: the
    /// card is read (one of its reads) and nothing is deposited.
    pub async fn preview_group_link(&mut self, link: &str) -> Result<GroupLinkPreview> {
        let secret = decode_group_link(link)?;
        let keys = LinkKeys::derive(&secret)?;
        let (class, content) = self.object_get(&keys.object.id, &keys.object.read_cap).await?;
        let card = InviteCard::open(&secret, class, &content, self.today())?;
        Ok(GroupLinkPreview { title: card.title, kind: card.kind, approval: card.approval, uses: card.uses, expires_day: Day(card.expires_day) })
    }

    /// Requests waiting for our decision in a group (accepted ones wait for
    /// their batch and are not listed).
    pub fn group_join_requests(&self, conversation: ConversationId) -> Result<Vec<JoinRequestView>> {
        let held = self.held(conversation)?;
        Ok(held
            .device
            .invites()
            .pending()
            .iter()
            .filter(|p| p.approval)
            .map(|p| JoinRequestView {
                request: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(p.request.nonce),
                display_name: p.request.display_name.clone(),
                invite: p.invite,
            })
            .collect())
    }

    /// Accepts or denies a held request.
    pub async fn decide_join_request(&mut self, conversation: ConversationId, request: &str, accept: bool) -> Result<()> {
        let nonce: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(request)
            .map_err(|_| CoreError::Invalid)?
            .try_into()
            .map_err(|_| CoreError::Invalid)?;
        let i = self.held_index(conversation)?;
        let mut opened = self.held_groups[i].device.invites_mut().take(&nonce).ok_or(CoreError::NotFound)?;
        self.dirty = true;
        if accept {
            // Decided: it waits for the batch like a request that needs no
            // decision.
            opened.approval = false;
            self.held_groups[i].device.invites_mut().hold(opened).map_err(CoreError::from)
        } else {
            self.deposit_group(&self.seal_reply(&JoinReply::Denied, &nonce)?).await.map(|_| ())
        }
    }

    /// Fetches the KeyPackages of `requests` and adds them in one commit;
    /// the replies go out once the feed orders it.
    async fn accept_requests(&mut self, conversation: ConversationId, requests: Vec<OpenedRequest>) -> Result<()> {
        let today = self.today();
        let mut adds = Vec::with_capacity(requests.len());
        let mut kept = Vec::with_capacity(requests.len());
        for r in requests {
            let kp = &r.request.key_package;
            let (class, content) = self.object_get(&kp.id, &kp.read_cap).await?;
            let kp = open_object(kp, class, &content)?;
            // Another approver's commit added it first.
            let i = self.held_index(conversation)?;
            let Client { provider, held_groups, .. } = self;
            if held_groups[i].device.joined_already(provider, &kp, today) {
                continue;
            }
            if held_groups[i].device.is_banned(provider, &kp, today) {
                self.drops.group_refused += 1;
                self.deposit_group(&self.seal_reply(&JoinReply::Denied, &r.request.nonce)?).await?;
                continue;
            }
            adds.push((r.invite, kp));
            kept.push(r);
        }
        // Past the uses left on a link, the excess is told no; the rest
        // still join.
        let i = self.held_index(conversation)?;
        let invites: Vec<_> = adds.iter().map(|(invite, _)| *invite).collect();
        let admitted = self.held_groups[i].device.admitted(&invites, today);
        let mut fits = admitted.iter();
        adds.retain(|_| fits.next().copied().unwrap_or(false));
        let (kept, excess): (Vec<_>, Vec<_>) = kept.into_iter().zip(admitted).partition(|(_, ok)| *ok);
        for (r, _) in excess {
            self.drops.group_refused += 1;
            self.deposit_group(&self.seal_reply(&JoinReply::Denied, &r.request.nonce)?).await?;
        }
        let kept: Vec<OpenedRequest> = kept.into_iter().map(|(r, _)| r).collect();
        if kept.is_empty() {
            return Ok(());
        }
        let requests = kept;
        let i = self.held_index(conversation)?;
        let Client { provider, held_groups, .. } = self;
        let device = &mut held_groups[i].device;
        let out = match device.approve(provider, &adds, today) {
            Ok(out) => out,
            Err(e @ (GroupError::CommitPending | GroupError::ProposalsPending)) => {
                // A group change is in flight: the requests wait for the
                // next duties run.
                for r in requests {
                    if let Err(fault) = device.invites_mut().hold(r) {
                        self.last_error = Some(format!("join request dropped: {fault}"));
                    }
                }
                return Err(group_error(e));
            }
            Err(e) => {
                // Refused (a banned or uncertified device, the cap): the
                // requester is told no.
                for r in &requests {
                    self.drops.group_refused += 1;
                    self.deposit_group(&self.seal_reply(&JoinReply::Denied, &r.request.nonce)?).await?;
                }
                return Err(group_error(e));
            }
        };
        device.invites_mut().await_replies(requests);
        self.send_commit(conversation, out, None).await
    }

    /// Replies to the joiners of our ordered add commit (from
    /// `publish_invitations`).
    pub(crate) async fn reply_to_joiners(
        &mut self,
        conversation: ConversationId,
        welcomes: &[bundle::Carried],
        trees: &[bundle::Carried],
        snapshots: &[bundle::Carried],
    ) -> Result<bool> {
        let i = self.held_index(conversation)?;
        let title = self.held_groups[i].name.clone();
        let requests = self.held_groups[i].device.invites_mut().take_replies();
        if requests.is_empty() {
            return Ok(false);
        }
        self.dirty = true;
        for (((r, welcome), tree), snapshot) in requests.iter().zip(welcomes).zip(trees).zip(snapshots) {
            let reply = JoinReply::Accepted { welcome: welcome.clone(), tree: tree.clone(), snapshot: snapshot.clone(), title: title.clone() };
            self.deposit_group(&self.seal_reply(&reply, &r.request.nonce)?).await?;
        }
        Ok(true)
    }

    /// Asks to leave a group; a member commits it.
    pub async fn leave_group(&mut self, conversation: ConversationId) -> Result<()> {
        let i = self.held_index(conversation)?;
        let (params, slot, accepts) = self.label_at();
        let Client { provider, held_groups, .. } = self;
        let deposit = held_groups[i].device.leave(provider, LabelAt { params: &params, slot, accepts }).map_err(group_error)?;
        self.dirty = true;
        self.deposit_group(&deposit).await.map(|_| ())
    }

    /// Request label keys of held groups and reply label keys of pending
    /// joins, for the watch entries.
    pub(crate) fn invite_keys(&self) -> Vec<(EpochKeys, ConversationId)> {
        let today = self.today();
        let mut out = Vec::new();
        for g in &self.held_groups {
            out.extend(g.device.request_keys(today).into_iter().map(|k| (k, g.conversation)));
        }
        for j in &self.group_joins {
            if let Ok(nonce) = join_nonce(&j.contact_key) {
                if let Some(keys) = (crate::group::invite::JoinTicket { group_id: j.group_id, nonce }).reply_keys() {
                    out.push((keys, conversation_of_group(&j.group_id)));
                }
            }
        }
        out
    }

    /// A join reply sealed under a label of the current slot.
    fn seal_reply(&self, reply: &JoinReply, nonce: &[u8; 32]) -> Result<crate::seams::OutgoingDeposit> {
        let (params, slot, accepts) = self.label_at();
        reply.seal(nonce, LabelAt { params: &params, slot, accepts })
    }

    /// An item under a request label of a held group or the reply label of
    /// a pending join.
    pub(crate) async fn on_invite_item(&mut self, conversation: ConversationId, item: &VerifiedItem) -> Result<()> {
        let label = Label::from_bytes(item.label);
        if let Ok(i) = self.held_index(conversation) {
            let today = self.today();
            let opened = self.held_groups[i].device.open_request(&label, &item.envelope[..], today);
            self.dirty = true;
            let opened = match opened {
                Ok(opened) => opened,
                Err(fault) => {
                    self.drops.group_refused += 1;
                    self.last_error = Some(format!("join request refused: {fault}"));
                    self.say_newer(conversation, fault);
                    return Ok(());
                }
            };
            // Held either way: one without approval is accepted by the
            // next duties run, when no commit of ours is in flight.
            let approval = opened.approval;
            if let Err(fault) = self.held_groups[i].device.invites_mut().hold(opened) {
                self.last_error = Some(format!("join request refused: {fault}"));
            }
            if approval {
                self.push_event(ClientEvent::JoinRequested { conversation: conversation.to_text() });
            }
            return Ok(());
        }
        self.on_join_reply(conversation, item).await
    }

    /// Says that a request or an answer needs an update, once for each
    /// conversation until a restart: anyone with a link can send many.
    fn say_newer(&mut self, conversation: ConversationId, fault: InviteFault) {
        if fault == InviteFault::Unsupported && self.group_duties.update_said.insert(conversation) {
            self.push_event(ClientEvent::UpdateNeeded { conversation: conversation.to_text() });
        }
    }

    pub(super) async fn on_join_reply(&mut self, conversation: ConversationId, item: &VerifiedItem) -> Result<()> {
        let Some(index) = self.group_joins.iter().position(|j| conversation_of_group(&j.group_id) == conversation) else {
            return Ok(());
        };
        let join = self.group_joins[index].clone();
        let reply = match JoinReply::open(&join_nonce(&join.contact_key)?, &Label::from_bytes(item.label), &item.envelope[..]) {
            Ok(reply) => reply,
            Err(fault) => {
                self.drops.group_refused += 1;
                self.last_error = Some(format!("join reply refused: {fault}"));
                self.say_newer(conversation, fault);
                return Ok(());
            }
        };
        let JoinReply::Accepted { welcome, tree, snapshot, title } = reply else {
            self.group_joins.remove(index);
            self.dirty = true;
            self.refresh_group_labels();
            self.push_event(ClientEvent::GroupChanged { conversation: conversation.to_text() });
            return Ok(());
        };
        // Another of our requests was accepted first, or no room is left:
        // the loader refuses a state with more than `MAX_GROUPS`.
        if self.is_group(conversation) || self.held_groups.len() >= super::groups::MAX_GROUPS {
            self.group_joins.remove(index);
            self.drops.group_refused += 1;
            self.dirty = true;
            self.refresh_group_labels();
            return Ok(());
        }
        let welcome = bundle::receive(self, &welcome, BundleKind::Welcome, self.now()).await?;
        let tree = bundle::receive(self, &tree, BundleKind::RatchetTree, self.now()).await?;
        let snapshot = bundle::receive(self, &snapshot, BundleKind::GroupSnapshot, self.now()).await?;
        let leaf = DeviceLeaf::restore(&self.provider, &join.signature_public, join.identity.clone())?;
        let device = GroupDevice::join(&self.provider, leaf, &welcome, &tree, &snapshot, self.today(), self.slots.large_class_devices()).map_err(group_error)?;
        if device.id() != join.group_id {
            self.drops.group_refused += 1;
            return Err(CoreError::from(InviteFault::WrongGroup));
        }
        let name = super::messaging::sanitize_display_name(&title);
        self.group_joins.remove(index);
        self.held_groups.push(HeldGroup {
            conversation,
            name: if name.is_empty() { "?".into() } else { name },
            device,
            contact_key: join.contact_key.clone(),
            pending_seq: None,
            pending_welcome: None,
            invitations: Vec::new(),
            pending_snapshot: None,
        });
        self.state.ext.left_groups.retain(|l| l.conversation != conversation);
        self.refresh_group_labels();
        self.dirty = true;
        self.push_event(ClientEvent::ContactAdded { contact_id: conversation.to_text() });
        self.push_event(ClientEvent::GroupChanged { conversation: conversation.to_text() });
        Ok(())
    }

    /// A counter of a group member skipped and still missing after
    /// `gap_alarm_ms` was withheld from this client: one alarm per group.
    pub(crate) fn group_gaps_due(&mut self) {
        let now = self.now();
        let delay = self.config.gap_alarm_ms;
        let mut withheld = Vec::new();
        for g in &mut self.held_groups {
            if g.device.due_gaps(now, delay) > 0 {
                withheld.push(g.conversation);
            }
        }
        for conversation in withheld {
            self.dirty = true;
            self.alarm_about(Alarm::MessageWithheld, &conversation.to_text());
        }
    }

    /// Invites contacts to a group: each gets, in its one-to-one
    /// conversation with us, the link of an invite of its own (one use, no
    /// approval, a week), which its client joins with.
    pub async fn invite_contacts_to_group(&mut self, conversation: ConversationId, contacts: &[String]) -> Result<()> {
        let today = self.today();
        for contact in contacts {
            if self.state.contacts.iter().all(|c| &c.id != contact) {
                return Err(CoreError::NotFound);
            }
            self.may_write_to(contact)?;
        }
        for contact in contacts {
            let i = self.held_index(conversation)?;
            let title = self.held_groups[i].name.clone();
            let new = self.held_groups[i].device.create_invite(&title, 1, false, DIRECT_INVITE_DAYS, today).map_err(group_error)?;
            if let Err(e) = self.object_put(&new.card, CARD_TTL_HOURS, CARD_MAX_READS).await {
                let i = self.held_index(conversation)?;
                self.held_groups[i].device.revoke_invite(new.id).map_err(group_error)?;
                return Err(e);
            }
            let shared = GroupEvent::InviteCreated { invite_id: new.id, secret: new.secret, uses: 1, approval: false, expires_day: Day(today + DIRECT_INVITE_DAYS - 1) };
            self.send_group_content(conversation, &AppContent::GroupEvent(shared)).await?;
            let invitation = GroupEvent::Invitation { link: GroupLinkSecret::from_bytes(*new.link), title };
            let new = self.new_message(ConversationId::from_text(contact)?)?;
            let (t, _, body) =
                crate::content::encode_content(&AppContent::GroupEvent(invitation), new.id).map_err(|_| CoreError::Invalid)?;
            debug_assert_eq!(t, ContentType::GroupEvent);
            self.send_app_as(contact, t, body, None, new).await?;
        }
        self.refresh_group_labels();
        self.dirty = true;
        Ok(())
    }

    /// A direct invitation from a contact: joined by the next maintenance
    /// run.
    pub(crate) fn offer_group(&mut self, from: &str, link: GroupLinkSecret, title: String) {
        if self.state.ext.group_offers.iter().any(|o| o.link == link) {
            return;
        }
        if self.state.ext.group_offers.len() >= MAX_GROUP_OFFERS {
            self.drops.group_offers_dropped += 1;
            return;
        }
        self.state.ext.group_offers.push(GroupOffer { link, title, from: from.to_owned(), failures: 0, newer: None });
        self.dirty = true;
    }

    /// Asks to join the groups of the direct invitations received; one that
    /// keeps failing is dropped and counted, one made with a later version
    /// waits until ours is updated or its card is gone.
    pub(crate) async fn join_group_offers(&mut self) -> Result<()> {
        let today = self.today();
        let mut held = std::mem::take(&mut self.state.ext.group_offers);
        let before = held.len();
        // Blocked since: neither joined nor said to need an update.
        held.retain(|o| !self.is_blocked(&o.from) && (offer_due(o) || o.newer.is_some_and(|n| today <= n.day.saturating_add(DIRECT_INVITE_DAYS))));
        self.dirty |= held.len() != before;
        let (offers, waiting): (Vec<_>, Vec<_>) = held.into_iter().partition(offer_due);
        self.state.ext.group_offers = waiting;
        if offers.is_empty() {
            return Ok(());
        }
        self.dirty = true;
        let name = self.state.display_name.clone();
        let mut outcome = Ok(());
        for mut offer in offers {
            let link = encode_link("", offer.link.as_bytes());
            let joined = self.join_group_by_link(&link, &name).await;
            match joined {
                Ok(_) => self.push_event(ClientEvent::GroupChanged { conversation: offer.from.clone() }),
                Err(CoreError::Unsupported) => self.offer_waits(offer),
                Err(e) => {
                    offer.failures += 1;
                    if offer.failures >= MAX_OFFER_FAILURES {
                        self.drops.group_offers_dropped += 1;
                        self.last_error = Some(format!("group invitation dropped: {e}"));
                    } else {
                        self.state.ext.group_offers.push(offer);
                    }
                    outcome = Err(e);
                }
            }
        }
        outcome
    }

    /// Keeps a direct invitation made with a later version, and says so the
    /// first time.
    fn offer_waits(&mut self, mut offer: GroupOffer) {
        if offer.newer.is_none() {
            self.push_event(ClientEvent::UpdateNeeded { conversation: offer.from.clone() });
        }
        let day = offer.newer.map_or(self.today(), |n| n.day);
        offer.newer = Some(NewerOffer { known: invites_known(), day });
        self.state.ext.group_offers.push(offer);
        self.dirty = true;
    }

    /// A member proposed to leave: commit it after a random delay.
    pub(crate) fn schedule_leave_commit(&mut self, conversation: ConversationId) {
        let (lo, hi) = LEAVE_DELAY_MS;
        let at = self.now() + lo + kdf::random_below(hi - lo).unwrap_or(0);
        self.group_duties.leave_commit_at.entry(conversation).or_insert(at);
    }

    /// When [`Self::group_duties`] has work, step by step as it runs them.
    pub(crate) fn group_duties_at(&self, due: &mut impl FnMut(u64)) {
        let now = self.now();
        let ext = &self.state.ext;
        let held = |c: &ConversationId| self.held_groups.iter().any(|g| g.conversation == *c);
        if !self.group_duties.badges_due.is_empty() {
            due(now);
        }
        if !ext.epoch_renewals.iter().all(|r| held(&r.conversation)) || !ext.group_changes.iter().all(|r| held(&r.conversation)) {
            due(now);
        }
        for g in &self.held_groups {
            if let Some(at) = g.device.next_gap_due(self.config.gap_alarm_ms) {
                due(at);
            }
            if g.device.is_removed() || g.pending_seq.is_some() || g.device.has_pending_commit() {
                continue;
            }
            let c = g.conversation;
            if ext.group_changes.iter().any(|r| r.conversation == c && r.lost) || g.device.leave_due() {
                due(now);
                continue;
            }
            if g.device.is_leaving() {
                continue;
            }
            if g.device.leaves_pending() > 0 {
                due(self.group_duties.leave_commit_at.get(&c).copied().unwrap_or(now));
                continue;
            }
            if self.group_duties.leave_commit_at.contains_key(&c) {
                due(now);
            }
            if g.device.invites().pending().iter().any(|p| !p.approval) {
                due(self.group_duties.batch_at.get(&c).copied().unwrap_or(now));
            }
            match ext.epoch_renewals.iter().find(|r| r.conversation == c) {
                Some(r) if r.epoch == g.device.epoch() => {
                    if g.device.active_this_epoch() {
                        due(r.due_ms);
                    }
                }
                _ => due(now),
            }
            match g.device.repair_level() {
                Ok(Some(_)) => due(self.group_duties.update_at.get(&c).copied().unwrap_or(now)),
                Ok(None) if self.group_duties.update_at.contains_key(&c) => due(now),
                Ok(None) => {}
                // The run fails on it.
                Err(_) => due(now),
            }
        }
    }

    /// Commits due leaves, accepts held requests of invites without
    /// approval, and sends the self updates the tree asks of this device.
    pub(crate) async fn group_duties(&mut self) -> Result<()> {
        let now = self.now();
        let conversations: Vec<ConversationId> = self.held_groups.iter().map(|g| g.conversation).collect();
        let before = self.state.ext.epoch_renewals.len();
        self.state.ext.epoch_renewals.retain(|r| conversations.contains(&r.conversation));
        self.state.ext.group_changes.retain(|r| conversations.contains(&r.conversation));
        self.dirty |= self.state.ext.epoch_renewals.len() != before;
        self.group_gaps_due();
        for conversation in std::mem::take(&mut self.group_duties.badges_due) {
            if !conversations.contains(&conversation) {
                continue;
            }
            if let Err(e) = Box::pin(self.send_group_badges(conversation)).await {
                self.group_duties.badges_due.insert(conversation);
                return Err(e);
            }
        }
        for conversation in conversations {
            let i = self.held_index(conversation)?;
            let g = &self.held_groups[i];
            if g.device.is_removed() || g.pending_seq.is_some() || g.device.has_pending_commit() {
                continue;
            }
            if let Some(at) = self.state.ext.group_changes.iter().position(|r| r.conversation == conversation && r.lost) {
                let record = self.state.ext.group_changes.remove(at);
                self.dirty = true;
                self.redo_group_change(conversation, record.change).await?;
                continue;
            }
            let g = &self.held_groups[i];
            if g.device.leave_due() {
                self.leave_group(conversation).await?;
                continue;
            }
            if g.device.is_leaving() {
                continue;
            }
            if g.device.leaves_pending() > 0 {
                let due = *self.group_duties.leave_commit_at.entry(conversation).or_insert(now + LEAVE_DELAY_MS.0);
                if due <= now {
                    self.group_duties.leave_commit_at.remove(&conversation);
                    let Client { provider, held_groups, .. } = self;
                    match held_groups[i].device.commit_leaves(provider) {
                        Ok(out) => self.send_commit(conversation, out, None).await?,
                        Err(GroupError::NothingToCommit) => {}
                        Err(e) => return Err(group_error(e)),
                    }
                }
                continue;
            }
            self.group_duties.leave_commit_at.remove(&conversation);
            let ready: Vec<[u8; 32]> = g.device.invites().pending().iter().filter(|p| !p.approval).map(|p| p.request.nonce).collect();
            let window = self.group_duties.batch_at.get(&conversation).copied().filter(|end| *end > now);
            if window.is_none() {
                self.group_duties.batch_at.remove(&conversation);
            }
            // The first request after a quiet window goes at once: a fixed
            // wait hides nothing from a Poste that knows it, and the window
            // still caps join commits at one per period.
            if !ready.is_empty() && window.is_none() {
                self.group_duties.batch_at.insert(conversation, now + self.config.join_batch_ms);
                let requests: Vec<OpenedRequest> = ready.iter().filter_map(|n| self.held_groups[i].device.invites_mut().take(n)).collect();
                self.dirty = true;
                self.accept_requests(conversation, requests).await?;
                continue;
            }
            let device = &self.held_groups[i].device;
            let jitter = kdf::random_below(EPOCH_UPDATE_JITTER_MS).unwrap_or(0);
            let (epoch, active) = (device.epoch(), device.active_this_epoch());
            let renewals_before = self.state.ext.epoch_renewals.clone();
            let renew = epoch_update_due(&mut self.state.ext.epoch_renewals, conversation, epoch, active, now, jitter);
            if self.state.ext.epoch_renewals != renewals_before {
                self.dirty = true;
            }
            if renew {
                let Client { provider, held_groups, .. } = self;
                let out = held_groups[i].device.self_update(provider).map_err(group_error)?;
                self.send_commit(conversation, out, None).await?;
                continue;
            }
            if let Some(level) = self.held_groups[i].device.repair_level().map_err(group_error)? {
                let wait = u64::from(TOP_LEVEL.saturating_sub(level)) * UPDATE_WINDOW_MS + kdf::random_below(UPDATE_WINDOW_MS).unwrap_or(0);
                let due = *self.group_duties.update_at.entry(conversation).or_insert(now + wait);
                if due <= now {
                    self.group_duties.update_at.remove(&conversation);
                    let Client { provider, held_groups, .. } = self;
                    let out = held_groups[i].device.self_update(provider).map_err(group_error)?;
                    self.send_commit(conversation, out, None).await?;
                }
            } else {
                self.group_duties.update_at.remove(&conversation);
            }
        }
        Ok(())
    }
}

/// Whether this version can enter a room of this kind. The rooms of a
/// private Kêr come in a later one: refused before anything is sent, since
/// the Welcome could not be used. ([`Client::preview_group_link`] names the
/// kind, so that the interface can say it.)
fn joinable(kind: GroupKind) -> Result<()> {
    if kind == GroupKind::KerRoom { Err(CoreError::Unsupported) } else { Ok(()) }
}

/// The cards this version can use, as a number that changes when they do:
/// the version of the card, and one bit for each kind of room it can enter.
fn invites_known() -> u32 {
    let kinds = (1..16u8).filter(|b| kind_of(*b).is_some_and(|kind| joinable(kind).is_ok()));
    kinds.fold(u32::from(CARD_VERSION) << 16, |known, b| known | 1 << b)
}

/// Whether to try a direct invitation now: not one that needs a later
/// version than ours.
pub(super) fn offer_due(offer: &GroupOffer) -> bool {
    offer.newer.is_none_or(|n| n.known != invites_known())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invitation_to_a_private_ker_asks_for_an_update() {
        use crate::group::policy::PolicyRule;
        use crate::household::group::{PolicyFault, Refusal};
        assert_eq!(joinable(GroupKind::KerRoom), Err(CoreError::Unsupported));
        assert_eq!(joinable(GroupKind::Community), Ok(()));
        // The same for a Welcome, which needs the Kêr's state log.
        let refused = crate::group::GroupError::Refused(Refusal::Policy(PolicyFault::Rule(PolicyRule::PinUnread)));
        assert_eq!(group_error(refused), CoreError::Unsupported);
    }

    fn updates_said(client: &mut Client) -> Vec<String> {
        let events = client.drain_events().into_iter();
        events.filter_map(|e| if let ClientEvent::UpdateNeeded { conversation } = e { Some(conversation) } else { None }).collect()
    }

    /// A direct invitation made with a later version is kept, said once and
    /// not read again; it is tried again once this version can do more.
    #[test]
    fn a_newer_direct_invitation_waits_for_the_update() {
        use crate::client::resend::tests::done;
        let mut c = crate::client::bench::client_at(1_793_000_000_000).unwrap();
        let from = ConversationId::from_bytes([4; 16]).to_text();
        c.offer_group(&from, GroupLinkSecret::from_bytes([7; 32]), "Club".into());
        let offer = c.state.ext.group_offers.remove(0);
        c.offer_waits(offer);
        assert_eq!(updates_said(&mut c), [from.as_str()]);
        for _ in 0..=MAX_OFFER_FAILURES {
            // No network here: reading the card would fail.
            assert_eq!(done(c.join_group_offers()), Ok(()));
        }
        assert_eq!((c.state.ext.group_offers.len(), c.state.ext.group_offers[0].failures), (1, 0));
        // It survives a restart, and an update makes it due.
        let saved = c.export_state().unwrap();
        let mut c = Client::new(c.config.clone(), Box::new(crate::client::bench::Offline(1_793_000_000_000)), Some(&saved)).unwrap();
        let kept = c.state.ext.group_offers[0].clone();
        assert!(!offer_due(&kept));
        c.state.ext.group_offers[0].newer.as_mut().unwrap().known -= 1 << 1;
        assert!(done(c.join_group_offers()).is_err(), "read again");
        // Still too new for that version: nothing more is said.
        let offer = c.state.ext.group_offers.remove(0);
        c.offer_waits(offer);
        assert_eq!(updates_said(&mut c), Vec::<String>::new());
        assert_eq!(c.state.ext.group_offers[0].newer, kept.newer);
        // Its card lives a week at most.
        c.state.ext.group_offers[0].newer.as_mut().unwrap().day -= DIRECT_INVITE_DAYS + 1;
        assert_eq!(done(c.join_group_offers()), Ok(()));
        assert!(c.state.ext.group_offers.is_empty());
    }

    /// An invitation whose sender was blocked or removed before it was read
    /// is dropped: nothing is fetched, nothing is said.
    #[test]
    fn an_invitation_of_someone_blocked_or_removed_says_nothing() {
        use crate::client::resend::tests::done;
        for (removed, newer) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut c = crate::client::bench::client().unwrap();
            let made = c.bench_conversation(1).unwrap();
            c.device = Some(made.device);
            let from = made.conversation.to_text();
            c.offer_group(&from, GroupLinkSecret::from_bytes([7; 32]), "Club".into());
            if newer {
                // Kept by an older version, tried again by this one.
                c.state.ext.group_offers[0].newer = Some(NewerOffer { known: 0, day: c.today() });
            }
            if removed { c.remove_contact(&from) } else { c.block(&from) }.unwrap();
            // No network here: reading the card would fail.
            assert_eq!(done(c.join_group_offers()), Ok(()), "removed {removed}, newer {newer}");
            assert!(c.state.ext.group_offers.is_empty());
            assert_eq!(updates_said(&mut c), Vec::<String>::new());
        }
    }

    /// A request to join, or the answer to ours, made with a later version
    /// is said once, not dropped in silence.
    #[test]
    fn a_newer_request_or_answer_asks_for_an_update() {
        use crate::client::resend::tests::done;
        use crate::household::cert::{member_credential, DeviceConvCert, DeviceRole};
        use crate::household::group::LeafKey;
        const NOW: u64 = 1_793_000_000_000;
        let mut c = crate::client::bench::client_at(NOW).unwrap();
        let item = |deposit: crate::seams::OutgoingDeposit, seq| VerifiedItem { seq, label: *deposit.label.as_bytes(), envelope: deposit.envelope.to_vec().into_boxed_slice().try_into().unwrap(), checkpoint_ms: NOW };

        // The admin's side.
        let group_id = [5; 32];
        let (ck, key) = (crate::sig::IdentityKey::generate().unwrap(), LeafKey::generate().unwrap());
        let cert = DeviceConvCert::issue(&ck, group_id, key.public(), DeviceRole::Authority, c.today()).unwrap();
        let mut device = GroupDevice::create(&c.provider, key.certify(member_credential(&ck.public(), &cert)), group_id, GroupKind::Community, "", 32).unwrap();
        let invite = device.create_invite("Club", 0, true, 7, c.today()).unwrap();
        let card = InviteCard::open(&invite.link, invite.card.reference.class, &invite.card.content, c.today()).unwrap();
        let conversation = conversation_of_group(&group_id);
        c.held_groups.push(HeldGroup { conversation, name: "Club".into(), device, contact_key: Vec::new(), pending_seq: None, pending_welcome: None, invitations: Vec::new(), pending_snapshot: None });
        let (params, slot, accepts) = c.label_at();
        let kp = crate::envelope::ObjectRef { id: [1; 32], read_cap: [2; 32], key: [3; 32], class: 3, digest: [4; 32] };
        for seq in 0..2 {
            let mut bytes = JoinRequest { nonce: [6; 32], key_package: kp.clone(), display_name: "Ewa".into() }.encode().unwrap();
            bytes[0] += 1;
            let deposit = JoinRequest::seal_encoded(&bytes, &invite.link, &card, LabelAt { params: &params, slot, accepts }).unwrap();
            done(c.on_invite_item(conversation, &item(deposit, seq))).unwrap();
        }
        assert_eq!(updates_said(&mut c), [conversation.to_text()]);

        // The side of who asked: the pending join stays.
        let other = [8; 32];
        c.group_key_package(&other, "Ewa").unwrap();
        let nonce = join_nonce(&c.group_joins[0].contact_key).unwrap();
        let deposit = JoinReply::seal_encoded(&[2, 1], &nonce, LabelAt { params: &params, slot, accepts }).unwrap();
        done(c.on_invite_item(conversation_of_group(&other), &item(deposit, 2))).unwrap();
        assert_eq!(updates_said(&mut c), [conversation_of_group(&other).to_text()]);
        assert_eq!(c.group_joins.len(), 1);
    }

    #[test]
    fn an_epoch_that_carried_a_message_is_renewed_after_a_day() {
        let mut renewals = Vec::new();
        let c = ConversationId::from_bytes([1; 16]);
        let day = MAX_EPOCH_AGE_MS;
        assert!(!epoch_update_due(&mut renewals, c, 3, true, 0, 500));
        assert!(!epoch_update_due(&mut renewals, c, 3, true, day + 499, 0));
        assert!(epoch_update_due(&mut renewals, c, 3, true, day + 500, 0));
        // No message in the epoch (sent or received): no update.
        assert!(!epoch_update_due(&mut renewals, c, 3, false, 2 * day, 0));
        // An epoch quiet for days is renewed by its first message.
        assert!(epoch_update_due(&mut renewals, c, 3, true, 5 * day, 0));
        // A new epoch starts the day again.
        assert!(!epoch_update_due(&mut renewals, c, 4, true, 5 * day, 0));
        assert!(epoch_update_due(&mut renewals, c, 4, true, 6 * day, 0));
        // The time survives a restart: it lives in the saved state.
        let saved = serde_json::to_vec(&renewals).unwrap();
        let mut restored: Vec<EpochRenewal> = serde_json::from_slice(&saved).unwrap();
        assert!(epoch_update_due(&mut restored, c, 4, true, 6 * day, 0));
        assert_eq!(restored.len(), 1);
    }

    #[test]
    fn group_links_round_trip() {
        let link = encode_link("https://q.example/#", &[7; 32]);
        assert!(link.starts_with("https://q.example/#group="));
        assert_eq!(decode_group_link(&link).unwrap(), [7; 32]);
        assert_eq!(decode_group_link(&link[link.len() - 43..]).unwrap(), [7; 32]);
        assert!(decode_group_link("https://q.example/#group=AAAA").is_err());
    }
}

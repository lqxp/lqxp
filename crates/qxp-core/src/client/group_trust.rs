//! What a member of a group knows about the other members beyond the MLS
//! roster: the names of members the admin log names after they left, the
//! members it verified and the badges members show there.
//! All of it is local; nothing reaches a server.
//!
//! A member is a per-group random contact key: nothing links it to
//! a contact, so verification is per group, over the two contact keys of
//! the group, by the same safety number and words as a one-to-one
//! conversation. The key behind a member never changes (the member is its
//! hash), so there is no "key changed" state here.
//!
//! A badge is shown to a group as a profile message carrying the proofs,
//! each bound to the group id and the presenter's member; a proof made
//! for another conversation or another member is refused and counted.

use serde::{Deserialize, Serialize};

use super::Client;
use crate::content::MAX_SHOWN_BADGES;
use crate::model::{AppContent, ConversationId, MemberListFingerprint, MemberRef, ProfileContent};
use crate::{badge, CoreError, Result};

/// Names, verification marks and badge proofs of the groups (state ext).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GroupTrust {
    /// The last name each member had, for members the admin log names.
    pub names: Vec<(ConversationId, MemberRef, String)>,
    pub verified: Vec<(ConversationId, MemberRef)>,
    /// Badges this account shows in a group: name, month, proof.
    pub shown: Vec<(ConversationId, String, u32, Vec<u8>)>,
    /// Proofs a member showed, not refused outright (one whose key is not
    /// in the log view yet is checked when read).
    pub peer: Vec<(ConversationId, MemberRef, Vec<Vec<u8>>)>,
}

impl GroupTrust {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// Every peer proof, for the log sync of the badge maintenance.
    pub(super) fn peer_proofs(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.peer.iter().flat_map(|(_, _, p)| p)
    }

    /// Groups with proofs of members, each once.
    pub(super) fn peer_conversations(&self) -> Vec<ConversationId> {
        let mut out: Vec<ConversationId> = self.peer.iter().map(|(c, ..)| *c).collect();
        out.sort_unstable_by_key(|c| *c.as_bytes());
        out.dedup();
        out
    }

    pub(super) fn retain_peer_proofs(&mut self, mut keep: impl FnMut(&[u8]) -> bool) -> u64 {
        let mut dropped = 0;
        for (_, _, proofs) in &mut self.peer {
            let before = proofs.len();
            proofs.retain(|p| keep(p));
            dropped += (before - proofs.len()) as u64;
        }
        self.peer.retain(|(_, _, p)| !p.is_empty());
        dropped
    }
}

/// Bound on remembered names per group: the log's length plus a full
/// roster would not reach it in practice.
const MAX_NAMES: usize = 2 * crate::group::MAX_ADMIN_LOG;

impl Client {
    /// Called after every change of a group: remembers the current names
    /// (a member removed by the next commit keeps its name in the log) and
    /// forgets what belongs to groups no longer held.
    pub(super) fn remember_group_names(&mut self, conversation: ConversationId) {
        let held: Vec<ConversationId> = self.held_groups.iter().map(|g| g.conversation).collect();
        let trust = &mut self.state.ext.group_trust;
        trust.names.retain(|(c, ..)| held.contains(c));
        trust.verified.retain(|(c, _)| held.contains(c));
        trust.shown.retain(|(c, ..)| held.contains(c));
        trust.peer.retain(|(c, ..)| held.contains(c));
        let Ok(g) = self.held(conversation) else { return };
        let names = g.device.member_names();
        let logged: Vec<MemberRef> = g.device.admin_log().iter().flat_map(|l| [Some(l.actor), action_member(&l.action)]).flatten().collect();
        let current = g.device.members();
        // Someone joined: the badges we show go again, for them (one
        // profile message per change that grew the group; the join batch
        // window caps those). The count lives in memory: the first change
        // after a start sends them once more.
        let count = current.len();
        let grew = self.group_duties.members_seen.insert(conversation, count).is_none_or(|before| count > before);
        if grew && self.state.ext.group_trust.shown.iter().any(|(c, ..)| *c == conversation) {
            self.group_duties.badges_due.insert(conversation);
        }
        let trust = &mut self.state.ext.group_trust;
        trust.names.retain(|(c, m, _)| *c != conversation || logged.contains(m) || current.contains(m));
        for (member, raw) in names {
            let name = super::messaging::sanitize_display_name(&String::from_utf8_lossy(&raw));
            if name.is_empty() {
                continue;
            }
            let count = trust.names.iter().filter(|(c, ..)| *c == conversation).count();
            match trust.names.iter_mut().find(|(c, m, _)| *c == conversation && *m == member) {
                Some(entry) => entry.2 = name,
                None if count < MAX_NAMES => trust.names.push((conversation, member, name)),
                None => {}
            }
        }
    }

    /// The names of the members of a group and of those its admin log
    /// names after they left (their last name here).
    pub fn group_log_names(&self, conversation: ConversationId) -> Result<Vec<(MemberRef, String)>> {
        let g = self.held(conversation)?;
        let mut out: Vec<(MemberRef, String)> =
            self.state.ext.group_trust.names.iter().filter(|(c, ..)| *c == conversation).map(|(_, m, n)| (*m, n.clone())).collect();
        for (member, raw) in g.device.member_names() {
            let name = super::messaging::sanitize_display_name(&String::from_utf8_lossy(&raw));
            if !name.is_empty() && !out.iter().any(|(m, _)| *m == member) {
                out.push((member, name));
            }
        }
        out.sort();
        Ok(out)
    }

    /// Our contact key of the group and the member's (a current member).
    fn member_keys(&self, conversation: ConversationId, member: MemberRef) -> Result<([u8; crate::sig::SLHDSA_PK_LEN], [u8; crate::sig::SLHDSA_PK_LEN])> {
        let g = self.held(conversation)?;
        let own = g.device.own_member().map_err(super::groups::group_error)?;
        if own == member {
            return Err(CoreError::Invalid);
        }
        let ours = g.device.member_key(own).ok_or(CoreError::NotFound)?;
        let theirs = g.device.member_key(member).ok_or(CoreError::NotFound)?;
        Ok((ours, theirs))
    }

    /// The safety number of a group member, compared out of band like a
    /// contact's.
    pub fn group_member_safety_number(&self, conversation: ConversationId, member: MemberRef) -> Result<String> {
        let (ours, theirs) = self.member_keys(conversation, member)?;
        Ok(crate::identity::safety_number(&ours, &theirs))
    }

    /// The same safety number as words.
    pub fn group_member_safety_words(&self, conversation: ConversationId, member: MemberRef) -> Result<Vec<String>> {
        let (ours, theirs) = self.member_keys(conversation, member)?;
        Ok(crate::identity::safety_words(&ours, &theirs).iter().map(|w| (*w).to_owned()).collect())
    }

    /// Words of the member list of the group's current epoch, 6
    /// from the EFF list (77 bits): members who read the same words hold
    /// the same devices of the same members.
    pub fn group_member_list_fingerprint(&self, conversation: ConversationId) -> Result<MemberListFingerprint> {
        let device = &self.held(conversation)?.device;
        let words: [&str; 6] = crate::identity::digest_words(&device.member_list_fingerprint());
        Ok(MemberListFingerprint { words: words.iter().map(|w| (*w).to_owned()).collect(), epoch: device.epoch() })
    }

    /// Marks a member verified, or not, after a comparison (this device
    /// only).
    pub fn set_group_member_verified(&mut self, conversation: ConversationId, member: MemberRef, verified: bool) -> Result<()> {
        self.member_keys(conversation, member)?;
        let marks = &mut self.state.ext.group_trust.verified;
        marks.retain(|e| *e != (conversation, member));
        if verified {
            marks.push((conversation, member));
        }
        self.dirty = true;
        Ok(())
    }

    #[must_use]
    pub(super) fn group_member_verified(&self, conversation: ConversationId, member: MemberRef) -> bool {
        self.state.ext.group_trust.verified.contains(&(conversation, member))
    }

    /// Badges the members show in the group, verified now against the
    /// witnessed log: each member with any, its badge names sorted.
    pub fn group_member_badges(&self, conversation: ConversationId) -> Result<Vec<(MemberRef, Vec<String>)>> {
        let group_id = self.held(conversation)?.device.id();
        let today = self.today();
        let ext = &self.state.ext;
        let mut out = Vec::new();
        for (_, member, proofs) in ext.group_trust.peer.iter().filter(|(c, ..)| *c == conversation) {
            let mut names: Vec<String> = proofs
                .iter()
                .filter_map(|p| badge::verify(&ext.log, ext.witnessed_size, p, &group_id, member.0.as_bytes(), today).ok().map(|(n, _)| n))
                .collect();
            names.sort();
            names.dedup();
            if !names.is_empty() {
                out.push((*member, names));
            }
        }
        out.sort();
        Ok(out)
    }

    /// Badges this account shows in the group (names, sorted).
    pub fn shown_group_badges(&self, conversation: ConversationId) -> Result<Vec<String>> {
        self.held(conversation)?;
        let mut names: Vec<String> =
            self.state.ext.group_trust.shown.iter().filter(|(c, ..)| *c == conversation).map(|(_, n, ..)| n.clone()).collect();
        names.sort();
        Ok(names)
    }

    /// Shows one of the account's badges to the group from now on: a
    /// proof for this group and our member, sent in a profile message.
    /// Members who join later get it again (`group_duties`).
    pub async fn show_group_badge(&mut self, conversation: ConversationId, name: &str) -> Result<()> {
        if !self.state.ext.badges.iter().any(|b| b == name) && name != badge::SENIORITY {
            return Err(CoreError::NotFound);
        }
        let (group_id, presenter) = {
            let g = self.held(conversation)?;
            (g.device.id(), *g.device.own_member().map_err(super::groups::group_error)?.0.as_bytes())
        };
        let shown = self.shown_group_badges(conversation)?;
        if shown.len() >= MAX_SHOWN_BADGES && !shown.iter().any(|s| s == name) {
            return Err(CoreError::Invalid);
        }
        let proof = Box::pin(self.badge_proof(name, &group_id, &presenter)).await?;
        let month = badge::month_of_day(self.today());
        let list = &mut self.state.ext.group_trust.shown;
        list.retain(|(c, n, ..)| !(*c == conversation && n == name));
        list.push((conversation, name.to_owned(), month, proof));
        self.dirty = true;
        Box::pin(self.send_group_badges(conversation)).await
    }

    /// Stops showing a badge to the group (a profile message without it).
    pub async fn hide_group_badge(&mut self, conversation: ConversationId, name: &str) -> Result<()> {
        if !self.shown_group_badges(conversation)?.iter().any(|s| s == name) {
            return Ok(());
        }
        self.state.ext.group_trust.shown.retain(|(c, n, ..)| !(*c == conversation && n == name));
        self.dirty = true;
        Box::pin(self.send_group_badges(conversation)).await
    }

    pub(super) async fn send_group_badges(&mut self, conversation: ConversationId) -> Result<()> {
        let today = self.today();
        let display_name = {
            let g = self.held(conversation)?;
            let own = g.device.own_member().map_err(super::groups::group_error)?;
            let raw = g.device.member_names().remove(&own).unwrap_or_default();
            super::messaging::sanitize_display_name(&String::from_utf8_lossy(&raw))
        };
        let badges = self
            .state
            .ext
            .group_trust
            .shown
            .iter()
            .filter(|(c, _, month, _)| *c == conversation && badge::current(*month, today))
            .map(|(.., p)| p.clone())
            .collect();
        // The receiver reads only the proofs; the name keeps coming from
        // the member's leaf.
        let display_name = if display_name.is_empty() { "-".to_owned() } else { display_name };
        let content = AppContent::Profile(ProfileContent { display_name, badges, ..ProfileContent::default() });
        self.send_app_content(conversation, &content).await.map(|_| ())
    }

    /// A member's badge proofs, received in a group profile message:
    /// those refused outright are counted and dropped; they replace the
    /// member's earlier ones.
    pub(super) fn on_group_badges(&mut self, conversation: ConversationId, member: MemberRef, proofs: Vec<Vec<u8>>) -> Result<()> {
        let group_id = self.held(conversation)?.device.id();
        let today = self.today();
        let ext = &self.state.ext;
        let mut kept = Vec::with_capacity(proofs.len());
        let mut refused = 0;
        for proof in proofs {
            match badge::verify(&ext.log, ext.witnessed_size, &proof, &group_id, member.0.as_bytes(), today) {
                Ok(_) | Err(CoreError::UntrustedKey) => kept.push(proof),
                Err(_) => refused += 1,
            }
        }
        self.drops.badge_proofs_refused += refused;
        let peer = &mut self.state.ext.group_trust.peer;
        peer.retain(|(c, m, _)| !(*c == conversation && *m == member));
        if !kept.is_empty() {
            peer.push((conversation, member, kept));
        }
        self.dirty = true;
        self.push_event(super::ClientEvent::GroupChanged { conversation: conversation.to_text() });
        Ok(())
    }
}

fn action_member(action: &crate::model::AdminAction) -> Option<MemberRef> {
    use crate::model::AdminAction as A;
    match action {
        A::Added { member }
        | A::Removed { member }
        | A::Banned { member }
        | A::Unbanned { member }
        | A::RoleChanged { member, .. }
        | A::Muted { member, .. }
        | A::Unmuted { member } => Some(*member),
        A::SettingsChanged | A::MessagesDeleted { .. } => None,
    }
}

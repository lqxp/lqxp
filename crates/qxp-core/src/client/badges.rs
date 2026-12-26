//! Anonymous badges in conversations ([`crate::badge`]).
//!
//! The user chooses, conversation by conversation, which badges to show.
//! Each one is a proof issued for that conversation and the contact key
//! used in it, sent in the profile; the peer checks it against the same
//! two values, so a proof copied anywhere else is refused.

use qxp_wire::op;

use super::state::{PeerBadges, ShownBadge};
use super::Client;
use crate::content::MAX_SHOWN_BADGES;
use crate::{badge, proto, tokens, CoreError, Result};

impl Client {
    /// The badge key of `(badge, month)`, in a log view synced just before.
    async fn logged_badge_key(&mut self, name: &str, month: u32) -> Result<tokens::TokenPublicKey> {
        self.sync_log_until(|c| c.state.ext.log.badge_key(name, month, c.state.ext.witnessed_size).is_some())
            .await?;
        self.check_config_logged()?;
        let key = self
            .state
            .ext
            .log
            .badge_key(name, month, self.state.ext.witnessed_size)
            .ok_or(CoreError::UntrustedKey)?;
        tokens::public_key_from_spki(&key.spki)
    }

    /// A proof of `name` for `conversation`, shown by the holder of the
    /// contact key `presenter`: one blinded request on a Guichet channel
    /// authenticated by the device session.
    pub async fn badge_proof(&mut self, name: &str, conversation: &[u8], presenter: &[u8; 32]) -> Result<Vec<u8>> {
        let month = badge::month_of_day(self.today());
        let public = Box::pin(self.logged_badge_key(name, month)).await?;
        let (request, pending) = badge::request(&public, name, month, conversation, presenter)?;
        let mut rpc = self.guichet().await?;
        let result = async {
            self.session_on(&mut rpc).await?;
            let body = proto::encode(&proto::BadgeIssueRequest {
                badge: name.to_owned(),
                month,
                requests: vec![request.to_vec()],
            });
            let response = rpc.call(op::BADGE_ISSUE, &body).await?;
            super::account::expect(&response, op::TOKENS)?;
            let reply: proto::TokensResponse = proto::decode(&response.body)?;
            let [signed] = reply.responses.as_slice() else {
                return Err(CoreError::Invalid);
            };
            Ok(tokens::finalize(&public, &pending, signed)?.to_vec())
        }
        .await;
        rpc.close().await;
        let proof = result?;
        badge::verify(&self.state.ext.log, self.state.ext.witnessed_size, &proof, conversation, presenter, self.today())?;
        Ok(proof)
    }

    /// Shows `name` to the contact from now on: a proof for this
    /// conversation, sent in a new profile.
    pub async fn show_badge(&mut self, contact_id: &str, name: &str) -> Result<()> {
        if !self.state.ext.badges.iter().any(|b| b == name) && name != badge::SENIORITY {
            return Err(CoreError::NotFound);
        }
        let shown = |c: &Self| c.state.ext.shown_badges.iter().filter(|s| s.contact_id == contact_id).count();
        if shown(self) >= MAX_SHOWN_BADGES && !self.is_shown(contact_id, name) {
            return Err(CoreError::Invalid);
        }
        let group_id = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?.group_id.clone();
        let presenter = self.own_key_for(contact_id)?;
        let proof = Box::pin(self.badge_proof(name, &group_id, &presenter)).await?;
        let month = badge::month_of_day(self.today());
        self.state.ext.shown_badges.retain(|s| !(s.contact_id == contact_id && s.badge == name));
        self.state.ext.shown_badges.push(ShownBadge { contact_id: contact_id.to_owned(), badge: name.to_owned(), month, proof });
        self.dirty = true;
        Box::pin(self.send_profile(contact_id)).await
    }

    /// Stops showing `name` to the contact (a new profile without it).
    pub async fn hide_badge(&mut self, contact_id: &str, name: &str) -> Result<()> {
        if !self.is_shown(contact_id, name) {
            return Ok(());
        }
        self.state.ext.shown_badges.retain(|s| !(s.contact_id == contact_id && s.badge == name));
        self.dirty = true;
        Box::pin(self.send_profile(contact_id)).await
    }

    fn is_shown(&self, contact_id: &str, name: &str) -> bool {
        self.state.ext.shown_badges.iter().any(|s| s.contact_id == contact_id && s.badge == name)
    }

    /// Badges shown to this contact (names, sorted).
    #[must_use]
    pub fn shown_badges(&self, contact_id: &str) -> Vec<String> {
        let mut names: Vec<String> =
            self.state.ext.shown_badges.iter().filter(|s| s.contact_id == contact_id).map(|s| s.badge.clone()).collect();
        names.sort();
        names
    }

    /// Proofs of the badges shown to this contact that are still current.
    pub(super) fn shown_badge_proofs(&self, contact_id: &str) -> Vec<Vec<u8>> {
        let today = self.today();
        self.state
            .ext
            .shown_badges
            .iter()
            .filter(|s| s.contact_id == contact_id && badge::current(s.month, today))
            .map(|s| s.proof.clone())
            .collect()
    }

    /// Keeps the proofs of a contact's new profile that are not refused
    /// outright; one whose key this device has not seen logged yet is kept
    /// and checked when read.
    pub(super) fn on_peer_badges(&mut self, contact_id: &str, proofs: Vec<Vec<u8>>) -> Result<()> {
        let (group_id, presenter) = {
            let contact = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?;
            (contact.group_id.clone(), contact.peer_ik)
        };
        let today = self.today();
        let log = &self.state.ext.log;
        let max_index = self.state.ext.witnessed_size;
        let mut kept = Vec::with_capacity(proofs.len());
        for proof in proofs {
            match badge::verify(log, max_index, &proof, &group_id, &presenter, today) {
                Ok(_) | Err(CoreError::UntrustedKey) => kept.push(proof),
                Err(_) => self.drops.badge_proofs_refused += 1,
            }
        }
        self.state.ext.peer_badges.retain(|p| p.contact_id != contact_id);
        if !kept.is_empty() {
            self.state.ext.peer_badges.push(PeerBadges { contact_id: contact_id.to_owned(), proofs: kept });
        }
        self.dirty = true;
        Ok(())
    }

    /// Now when [`Self::badges_due`] has a proof naming a key the log view
    /// does not have yet.
    pub(super) fn badges_due_at(&self, due: &mut impl FnMut(u64)) {
        let ext = &self.state.ext;
        let known = |proof: &[u8]| tokens::parse(proof).is_ok_and(|t| ext.log.badge_key_by_id(t.key_id, ext.witnessed_size).is_some());
        if !ext.peer_badges.iter().flat_map(|p| &p.proofs).chain(ext.group_trust.peer_proofs()).all(|proof| known(&proof[..])) {
            due(self.now());
        }
    }

    /// Maintenance step: prunes, and syncs the log view when a contact's
    /// proof names a key not seen yet; a key still absent after the sync
    /// was never logged, and its proofs are refused.
    pub(super) async fn badges_due(&mut self) -> Result<()> {
        self.prune_badges();
        let known = |c: &Self, proof: &[u8]| {
            tokens::parse(proof).is_ok_and(|t| c.state.ext.log.badge_key_by_id(t.key_id, c.state.ext.witnessed_size).is_some())
        };
        if self.state.ext.peer_badges.iter().flat_map(|p| &p.proofs).chain(self.state.ext.group_trust.peer_proofs()).all(|proof| known(self, &proof[..])) {
            return Ok(());
        }
        Box::pin(self.sync_log()).await?;
        let mut peers = std::mem::take(&mut self.state.ext.peer_badges);
        for peer in &mut peers {
            let before = peer.proofs.len();
            peer.proofs.retain(|proof| known(self, &proof[..]));
            self.drops.badge_proofs_refused += (before - peer.proofs.len()) as u64;
        }
        peers.retain(|p| !p.proofs.is_empty());
        self.state.ext.peer_badges = peers;
        let mut trust = std::mem::take(&mut self.state.ext.group_trust);
        self.drops.badge_proofs_refused += trust.retain_peer_proofs(|proof| known(self, proof));
        // Proofs that waited for the log view now verify: the member lists change.
        for conversation in trust.peer_conversations() {
            self.push_event(super::ClientEvent::GroupChanged { conversation: conversation.to_text() });
        }
        self.state.ext.group_trust = trust;
        self.dirty = true;
        Ok(())
    }

    /// Forgets the badges of removed conversations and the proofs this
    /// device shows that have expired.
    fn prune_badges(&mut self) {
        let today = self.today();
        let contacts = &self.state.contacts;
        let before = (self.state.ext.shown_badges.len(), self.state.ext.peer_badges.len());
        self.state.ext.shown_badges.retain(|s| badge::current(s.month, today) && contacts.iter().any(|c| c.id == s.contact_id));
        self.state.ext.peer_badges.retain(|p| contacts.iter().any(|c| c.id == p.contact_id));
        if before != (self.state.ext.shown_badges.len(), self.state.ext.peer_badges.len()) {
            self.dirty = true;
        }
    }

    /// Badges the contact shows in this conversation, verified now against
    /// the witnessed log (names, sorted; expired ones are left out).
    #[must_use]
    pub fn contact_badges(&self, contact_id: &str) -> Vec<String> {
        let Some(contact) = self.state.contacts.iter().find(|c| c.id == contact_id) else {
            return Vec::new();
        };
        let Some(peer) = self.state.ext.peer_badges.iter().find(|p| p.contact_id == contact_id) else {
            return Vec::new();
        };
        let today = self.today();
        let mut names: Vec<String> = peer
            .proofs
            .iter()
            .filter_map(|proof| {
                badge::verify(&self.state.ext.log, self.state.ext.witnessed_size, proof, &contact.group_id, &contact.peer_ik, today)
                    .ok()
                    .map(|(name, _)| name)
            })
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

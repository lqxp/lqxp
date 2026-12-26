//! Invitations: KeyPackage object, Welcome object, reply under a slot label of keys from the link secret.


use crate::model::Alarm;
use super::state::{
    Contact, ContactState, DepositKind, GroupMeta, Invite,
};
use super::{Client, ClientEvent};
use crate::envelope::{
    invite_keys, open_envelope, open_invite_object, open_object, seal_object, seal_object_with,
};
use crate::feed::VerifiedItem;
use crate::mls::{validate_key_package, CheckedWelcome, Group};
use crate::proto;
use crate::tokens::Context;
use crate::translog::KtRole;
use crate::{kdf, CoreError, Result};
use super::messaging::*;

impl Client {
    // ---- invitations ---------------------------------------------------------

    /// Creates an invitation link. The link secret never reaches a server.
    pub async fn create_invite(&mut self) -> Result<String> {
        let secret = self.new_invite().await?;
        Ok(format!("{}{}", self.config.invite_base, super::encode_invite(&secret)))
    }

    /// Creates a short invite code: a new invitation whose
    /// link secret is stored, encrypted, under the code for 10 minutes and
    /// one read. Returns the code and its expiry (milliseconds).
    pub async fn create_invite_code(&mut self) -> Result<(String, u64)> {
        let secret = self.new_invite().await?;
        let code = crate::invitecode::generate()?;
        let now = self.now();
        let keys = crate::invitecode::keys(&code, crate::invitecode::window(now))?;
        let sealed = seal_object_with(&keys, &secret)?;
        self.object_put(&sealed, 0, 1).await?;
        let expires = (now + u64::from(qxp_wire::body::SHORT_OBJECT_TTL_MINUTES) * 60_000).div_ceil(60_000) * 60_000;
        Ok((code, expires))
    }

    /// Accepts a short invite code: finds the invitation in the windows
    /// the code may belong to (each try costs a read token), then accepts
    /// it like a link. `NotFound` when the code is unknown, used or expired.
    pub async fn accept_invite_code(&mut self, code: &str) -> Result<String> {
        self.ensure_device()?;
        crate::invitecode::normalize(code)?;
        for window in crate::invitecode::candidate_windows(self.now()) {
            let keys = crate::invitecode::keys(code, window)?;
            match self.object_get(&keys.id, &keys.read_cap).await {
                Ok((class, content)) => {
                    let secret: [u8; 32] = open_invite_object(&keys, class, &content)?
                        .try_into()
                        .map_err(|_| CoreError::Invalid)?;
                    return Box::pin(self.accept_invite_secret(secret)).await;
                }
                Err(CoreError::Remote(code)) if code == qxp_wire::body::ErrorCode::NotFound as u16 => {}
                Err(e) => return Err(e),
            }
        }
        Err(CoreError::NotFound)
    }

    /// Publishes a new invitation (KeyPackage object, reply target) and
    /// returns its link secret.
    async fn new_invite(&mut self) -> Result<[u8; 32]> {
        self.ensure_device()?;
        let secret: [u8; 32] = kdf::random()?;
        let keys = invite_keys(&secret)?;
        // A fresh contact key per invitation: whoever accepts it
        // sees a key no other contact has seen.
        let persona = self.persona_for_new_invite(&secret)?;
        let key_package = self.personas.get(&persona).ok_or(CoreError::State("persona"))?.key_package(&self.provider)?;
        let payload = proto::encode(&proto::InvitePayload {
            key_package,
            display_name: self.state.display_name.clone(),
        });
        let sealed = seal_object_with(&keys.object, &payload)?;
        self.object_put(&sealed, INVITE_TTL_HOURS, INVITE_MAX_READS).await?;
        self.state.invites.push(Invite {
            secret,
            created_ms: self.now(),
            used: false,
        });
        self.entry_maps.clear();
        self.dirty = true;
        Ok(secret)
    }

    /// Accepts an invitation link: creates the conversation and replies.
    pub async fn accept_invite(&mut self, link: &str) -> Result<String> {
        self.ensure_device()?;
        let secret = super::decode_invite(link)?;
        Box::pin(self.accept_invite_secret(secret)).await
    }

    async fn accept_invite_secret(&mut self, secret: [u8; 32]) -> Result<String> {
        if self.state.invites.iter().any(|i| i.secret == secret) {
            return Err(CoreError::State("own invitation"));
        }
        let keys = invite_keys(&secret)?;
        let (class, content) = self.object_get(&keys.object.id, &keys.object.read_cap).await?;
        let payload: proto::InvitePayload = proto::decode(&open_invite_object(&keys.object, class, &content)?)?;
        let (key_package, peer) = validate_key_package(&self.provider, &payload.key_package)?;
        if self.is_own_key(&peer.ik_public) {
            return Err(CoreError::State("own invitation"));
        }
        if self.key_blocked(&kdf::sha256(&[&peer.ik_public])) {
            return Err(CoreError::Blocked);
        }
        if self.key_revoked(&peer.ik_public).await? {
            self.kt.revoked += 1;
            self.alarm(Alarm::ContactKeyRevoked);
            return Err(CoreError::State("contact key revoked"));
        }
        if self.state.contacts.iter().any(|c| c.peer_ik == peer.ik_public) {
            return Err(CoreError::State("already a contact"));
        }
        let contact_id = message_id(&kdf::random()?);
        let persona = self.persona_for_new_contact(&contact_id)?;
        let device = self.personas.get(&persona).ok_or(CoreError::State("persona"))?;
        let mut group = Group::create(&self.provider, device)?;
        let (_commit, welcome) = group.add(&self.provider, device, key_package)?;
        // Nobody else can commit in this new group: apply at once.
        group.merge_pending(&self.provider)?;
        let sealed = seal_object(&welcome)?;
        self.object_put(&sealed, OBJECT_TTL_HOURS, WELCOME_MAX_READS).await?;

        let group_id = group.id();
        self.state.adopt_key_approvals();
        self.state.contacts.push(Contact {
            id: contact_id.clone(),
            group_id: group_id.clone(),
            peer_ik: peer.ik_public,
            display_name: sanitize_display_name(&payload.display_name),
            verified: false,
            state: ContactState::AwaitingPeer,
            created_ms: self.now(),
        });
        self.state.groups.push(GroupMeta {
            group_id: group_id.clone(),
            contact_id: contact_id.clone(),
            epoch: group.epoch(),
            sent: 0,
            pending_commit_label: None,
            msgs_since_update: 0,
            last_update_ms: self.now(),
            seen_ids: std::collections::VecDeque::new(),
            epochs: Vec::new(),
        });
        self.kt_track(&contact_id, &keys.kt_key, KtRole::Accepter)?;
        self.ensure_epoch(&group_id, &group)?;
        self.dirty = true;

        let reply = proto::encode(&proto::InviteReply {
            welcome: Some(ref_to_msg(&sealed.reference)),
            display_name: self.state.display_name.clone(),
        });
        let token = match self.take_token(Context::Deposit).await {
            Ok(token) => token,
            Err(CoreError::NoToken) => Vec::new(),
            Err(e) => return Err(e),
        };
        let now = self.now();
        let seal = super::state::SealRef::InviteReply { secret };
        self.queue_deposit(seal, reply, DepositKind::InviteReply, token, now)
            .await?;
        self.push_event(ClientEvent::ContactAdded {
            contact_id: contact_id.clone(),
        });
        self.apply_default_timer(&contact_id).await;
        Ok(contact_id)
    }

    pub(super) async fn on_invite_reply(&mut self, secret: [u8; 32], keys: &crate::label::EpochKeys, item: &VerifiedItem) -> Result<()> {
        let Ok(plain) = open_envelope(&*keys.envelope_key(&item.label)?, &item.label, &item.envelope[..]) else {
            self.drops.wrong_key += 1;
            return Ok(());
        };
        let reply: proto::InviteReply = proto::decode(&plain)?;
        let Some(invite) = self.state.invites.iter().find(|i| i.secret == secret) else {
            return Ok(());
        };
        if invite.used {
            self.alarm(Alarm::InviteReused);
            return Ok(());
        }
        let welcome_ref = msg_to_ref(reply.welcome.as_ref().ok_or(CoreError::Invalid)?)?;
        self.reaction_delay().await;
        let (class, content) = self.object_get(&welcome_ref.id, &welcome_ref.read_cap).await?;
        let welcome = open_object(&welcome_ref, class, &content)?;
        let checked = CheckedWelcome::new(&self.provider, &welcome, self.today())?;
        let persona = self.invite_persona(&secret)?;
        let me = persona.identity_public();
        let own_device = persona.record.device_id;
        // An invitation's Welcome holds the two devices that start the
        // conversation, nothing else.
        if checked.members.len() != 2
            || !checked.paired.is_empty()
            || !checked
                .members
                .iter()
                .any(|(_, id)| id.ik_public == me && id.device_id == own_device)
        {
            self.alarm(Alarm::InviteBadWelcome);
            return Ok(());
        }
        let Some((_, peer)) = checked.members.iter().find(|(_, id)| id.ik_public != me).cloned() else {
            self.alarm(Alarm::InviteBadWelcome);
            return Ok(());
        };
        if self.key_blocked(&kdf::sha256(&[&peer.ik_public])) {
            // Refused without a word: the blocked person learns nothing.
            return Ok(());
        }
        if self.key_revoked(&peer.ik_public).await? {
            self.kt.revoked += 1;
            self.alarm(Alarm::ContactKeyRevoked);
            return Ok(());
        }
        if self.state.contacts.iter().any(|c| c.peer_ik == peer.ik_public) {
            self.alarm(Alarm::InviteDuplicateContact);
            return Ok(());
        }
        let group = checked.join(&self.provider)?;
        let group_id = group.id();
        let contact_id = message_id(&kdf::random()?);
        self.state.adopt_key_approvals();
        self.state.contacts.push(Contact {
            id: contact_id.clone(),
            group_id: group_id.clone(),
            peer_ik: peer.ik_public,
            display_name: sanitize_display_name(&reply.display_name),
            verified: false,
            state: ContactState::Active,
            created_ms: self.now(),
        });
        self.state.groups.push(GroupMeta {
            group_id: group_id.clone(),
            contact_id: contact_id.clone(),
            epoch: group.epoch(),
            sent: 0,
            pending_commit_label: None,
            msgs_since_update: 0,
            last_update_ms: self.now(),
            seen_ids: std::collections::VecDeque::new(),
            epochs: Vec::new(),
        });
        if let Some(invite) = self.state.invites.iter_mut().find(|i| i.secret == secret) {
            invite.used = true;
        }
        self.attach_invite_persona(&secret, &contact_id);
        self.kt_track(&contact_id, &invite_keys(&secret)?.kt_key, KtRole::Inviter)?;
        self.ensure_epoch(&group_id, &group)?;
        self.entry_maps.clear();
        self.dirty = true;
        self.push_event(ClientEvent::ContactAdded {
            contact_id: contact_id.clone(),
        });
        // Best effort: the object expires anyway.
        let keys = invite_keys(&secret)?;
        let _ = self.object_delete(&keys.object.id, &keys.object.delete_cap).await;
        self.send_profile(&contact_id).await?;
        self.apply_default_timer(&contact_id).await;
        Ok(())
    }
}

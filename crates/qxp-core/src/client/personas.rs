//! Per-conversation contact keys.
//!
//! Every invitation and every accepted invitation draws a fresh persona
//! ([`Device::create_persona`]): the KeyPackage, the leaf and every
//! signature of that conversation use it, so two contacts never see a
//! common key and the safety number of a conversation is computed over its
//! two contact keys. The identity key only signs a binding of each contact
//! key, kept here for the household.
//!
//! Conversations created before contact keys keep using the device
//! credential (their peer already holds it); new ones never do.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use super::Client;
use crate::household::group::DeviceLeaf;
use crate::mls::{Device, DeviceRecord, LeafSigner};
use crate::{kdf, CoreError, Result};

/// A persisted persona: the encoded [`DeviceRecord`] (contact key secret,
/// certificate, signer public key; the signer secret is in the MLS
/// storage), the `IK` binding, and what it is used for.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PersonaRecord {
    /// base64url of the postcard-encoded [`DeviceRecord`].
    pub record: SecretText,
    /// base64url of the SLH-DSA binding by `IK`.
    pub binding: String,
    /// `SHA-256` of the invitation secret it was drawn for.
    pub invite: Option<[u8; 32]>,
    /// Conversation it is used in.
    pub contact: Option<String>,
    /// Drawn for a rotation of that conversation's contact key: signs
    /// only once the rotation commit is merged.
    pub next: bool,
}

/// Text holding a secret, wiped when dropped.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretText(String);

impl SecretText {
    pub(crate) fn new(text: String) -> Self {
        Self(text)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

fn invite_tag(secret: &[u8; 32]) -> [u8; 32] {
    kdf::sha256(&[b"qxp/persona/invite", secret])
}

pub(crate) fn decode_record(record: &PersonaRecord) -> Result<DeviceRecord> {
    let bytes = zeroize::Zeroizing::new(B64URL.decode(&record.record.0).map_err(|_| CoreError::Serialization)?);
    postcard::from_bytes(&bytes).map_err(|_| CoreError::Serialization)
}

impl Client {
    /// Restores the personas from the state (startup).
    pub(crate) fn load_personas(&mut self) -> Result<()> {
        self.personas.clear();
        for persona in &self.state.ext.personas {
            let device = Device::restore(&self.provider, decode_record(persona)?)?;
            self.personas.insert(device.identity_public(), device);
        }
        self.enrollee = match &self.state.ext.enrolment {
            Some(record) => Some(crate::household::enrol::Enrollee::from_record(&self.provider, record)?),
            None => None,
        };
        self.leaves.clear();
        for joined in &self.state.ext.joined {
            let leaf = DeviceLeaf::restore(&self.provider, &joined.signature_public, joined.credential.clone())?;
            self.leaves.insert(joined.contact_id.clone(), leaf);
        }
        Ok(())
    }

    /// Draws a persona and records it.
    fn new_persona(&mut self, invite: Option<[u8; 32]>, contact: Option<String>) -> Result<[u8; 32]> {
        self.ensure_device()?;
        let (persona, binding) = self.device()?.create_persona(&self.provider, self.today())?;
        let encoded = zeroize::Zeroizing::new(postcard::to_allocvec(&persona.record).map_err(|_| CoreError::Serialization)?);
        let key = persona.identity_public();
        self.state.ext.personas.push(PersonaRecord {
            record: SecretText(B64URL.encode(&encoded[..])),
            binding: B64URL.encode(&binding),
            invite: invite.as_ref().map(invite_tag),
            contact,
            next: false,
        });
        self.personas.insert(key, persona);
        self.dirty = true;
        Ok(key)
    }

    /// Persona of a new invitation.
    pub(crate) fn persona_for_new_invite(&mut self, secret: &[u8; 32]) -> Result<[u8; 32]> {
        self.new_persona(Some(*secret), None)
    }

    /// Persona of a new conversation we start by accepting an invitation.
    pub(crate) fn persona_for_new_contact(&mut self, contact_id: &str) -> Result<[u8; 32]> {
        self.new_persona(None, Some(contact_id.to_owned()))
    }

    /// Persona drawn for one of our invitations.
    pub(crate) fn invite_persona(&self, secret: &[u8; 32]) -> Result<&Device> {
        let tag = invite_tag(secret);
        let record = self
            .state
            .ext
            .personas
            .iter()
            .find(|p| p.invite == Some(tag))
            .ok_or(CoreError::State("no persona for this invitation"))?;
        let key = decode_record(record)?.identity_public;
        self.personas.get(&key).ok_or(CoreError::State("persona"))
    }

    /// The invitation's persona now belongs to a conversation.
    pub(crate) fn attach_invite_persona(&mut self, secret: &[u8; 32], contact_id: &str) {
        let tag = invite_tag(secret);
        if let Some(p) = self.state.ext.personas.iter_mut().find(|p| p.invite == Some(tag)) {
            p.invite = None;
            p.contact = Some(contact_id.to_owned());
            self.dirty = true;
        }
    }

    /// What signs in a conversation: its persona, or the device for a
    /// conversation created before contact keys.
    pub(crate) fn signer_for(&self, contact_id: &str) -> Result<&Device> {
        match self.state.ext.personas.iter().find(|p| p.contact.as_deref() == Some(contact_id) && !p.next) {
            Some(record) => {
                let key = decode_record(record)?.identity_public;
                self.personas.get(&key).ok_or(CoreError::State("persona"))
            }
            None => self.device(),
        }
    }

    /// What signs our leaf in a conversation: the leaf this device got
    /// from the household, or [`Self::signer_for`].
    pub(crate) fn leaf_signer_for(&self, contact_id: &str) -> Result<&dyn LeafSigner> {
        match self.leaves.get(contact_id) {
            Some(leaf) => Ok(leaf),
            None => Ok(self.signer_for(contact_id)?),
        }
    }

    /// Persona of a restore of a 1:1 from the words; it belongs to the
    /// conversation once the contact's Welcome is joined.
    pub(crate) fn persona_for_rejoin(&mut self) -> Result<[u8; 32]> {
        self.new_persona(None, None)
    }

    /// A restore persona whose request failed.
    pub(crate) fn forget_rejoin_persona(&mut self, key: &[u8; 32]) {
        self.state.ext.personas.retain(|p| decode_record(p).map_or(true, |r| r.identity_public != *key));
        if let Err(e) = self.forget_persona(key) {
            self.last_error = Some(format!("persona signer not deleted: {e:?}"));
        }
        self.dirty = true;
    }

    /// Persona of a rotation of a conversation's contact key.
    pub(crate) fn persona_for_rotation(&mut self, contact_id: &str) -> Result<[u8; 32]> {
        self.drop_next_persona(contact_id);
        let key = self.new_persona(None, Some(contact_id.to_owned()))?;
        if let Some(p) = self.state.ext.personas.last_mut() {
            p.next = true;
        }
        Ok(key)
    }

    /// The persona a pending rotation of this conversation draws.
    pub(crate) fn next_persona(&self, contact_id: &str) -> Result<&Device> {
        let record = self
            .state
            .ext
            .personas
            .iter()
            .find(|p| p.contact.as_deref() == Some(contact_id) && p.next)
            .ok_or(CoreError::State("no rotation pending"))?;
        let key = decode_record(record)?.identity_public;
        self.personas.get(&key).ok_or(CoreError::State("persona"))
    }

    /// The rotation commit is merged: the new persona signs and the old one
    /// is forgotten. Returns the new contact key, if a rotation was pending.
    pub(crate) fn promote_next_persona(&mut self, contact_id: &str) -> Result<Option<[u8; 32]>> {
        let of = |p: &PersonaRecord| p.contact.as_deref() == Some(contact_id);
        if !self.state.ext.personas.iter().any(|p| of(p) && p.next) {
            return Ok(None);
        }
        let mut old = Vec::new();
        for p in self.state.ext.personas.iter().filter(|p| of(p) && !p.next) {
            old.push(decode_record(p)?.identity_public);
        }
        self.state.ext.personas.retain(|p| !of(p) || p.next);
        for p in self.state.ext.personas.iter_mut().filter(|p| of(p)) {
            p.next = false;
        }
        for key in old {
            self.forget_persona(&key)?;
        }
        self.dirty = true;
        self.own_key_for(contact_id).map(Some)
    }

    /// The rotation commit lost or was never sent: its persona is dropped.
    /// Returns whether one was pending.
    pub(crate) fn drop_next_persona(&mut self, contact_id: &str) -> bool {
        let mut dropped = Vec::new();
        self.state.ext.personas.retain(|p| {
            let next = p.contact.as_deref() == Some(contact_id) && p.next;
            if next {
                if let Ok(record) = decode_record(p) {
                    dropped.push(record.identity_public);
                }
            }
            !next
        });
        for key in &dropped {
            if let Err(e) = self.forget_persona(key) {
                self.last_error = Some(format!("persona signer not deleted: {e:?}"));
            }
        }
        self.dirty |= !dropped.is_empty();
        !dropped.is_empty()
    }

    /// Forgets a persona that signs nothing any more, and wipes its MLS
    /// signer: a rotation leaves no old key that could still sign.
    fn forget_persona(&mut self, key: &[u8; 32]) -> Result<()> {
        match self.personas.remove(key) {
            Some(persona) => persona.forget(&self.provider),
            None => Ok(()),
        }
    }

    /// Our contact key in a conversation (what the peer sees).
    /// In a conversation joined from the household, the key in use is the
    /// last own key key transparency holds: the authority device may have
    /// rotated it since the certificate of our leaf.
    pub(crate) fn own_key_for(&self, contact_id: &str) -> Result<[u8; 32]> {
        if self.leaves.contains_key(contact_id) {
            return self
                .state
                .ext
                .kt
                .iter()
                .find(|k| k.contact_id == contact_id)
                .and_then(|k| k.own_keys.last().copied())
                .ok_or(CoreError::State("joined conversation without its keys"));
        }
        Ok(self.signer_for(contact_id)?.identity_public())
    }

    /// Whether a key is one of ours (device or persona).
    pub(crate) fn is_own_key(&self, key: &[u8; 32]) -> bool {
        self.device.as_ref().is_some_and(|d| &d.identity_public() == key) || self.personas.contains_key(key)
    }

    /// Forgets the personas of expired invitations and removed
    /// conversations (their keys sign nothing any more).
    pub(crate) fn prune_personas(&mut self) {
        let invites: Vec<[u8; 32]> = self.state.invites.iter().map(|i| invite_tag(&i.secret)).collect();
        let contacts: Vec<String> = self.state.contacts.iter().map(|c| c.id.clone()).collect();
        let rejoins: Vec<[u8; 32]> = self.state.ext.rejoins.iter().map(|r| r.persona).collect();
        let before = self.state.ext.personas.len();
        let mut removed = Vec::new();
        self.state.ext.personas.retain(|p| {
            let keep = p.invite.is_some_and(|t| invites.contains(&t))
                || p.contact.as_ref().is_some_and(|c| contacts.contains(c))
                || (p.contact.is_none() && decode_record(p).is_ok_and(|r| rejoins.contains(&r.identity_public)));
            if !keep {
                if let Ok(record) = decode_record(p) {
                    removed.push(record.identity_public);
                }
            }
            keep
        });
        for key in removed {
            if let Err(e) = self.forget_persona(&key) {
                self.last_error = Some(format!("persona signer not deleted: {e:?}"));
            }
        }
        if self.state.ext.personas.len() != before {
            self.dirty = true;
        }
        let joined = self.state.ext.joined.len();
        self.state.ext.joined.retain(|j| contacts.contains(&j.contact_id));
        let gone: Vec<String> = self.leaves.keys().filter(|c| !contacts.contains(c)).cloned().collect();
        for contact in gone {
            if let Some(leaf) = self.leaves.remove(&contact) {
                if let Err(e) = leaf.forget(&self.provider) {
                    self.last_error = Some(format!("leaf signer not deleted: {e:?}"));
                }
            }
        }
        self.dirty |= self.state.ext.joined.len() != joined;
    }

    /// Checks the `IK` binding of every persona (household integrity; a
    /// failure means a corrupted or substituted state).
    pub fn check_personas(&self) -> Result<usize> {
        let ik = self.device()?.identity_public();
        for record in &self.state.ext.personas {
            let key = decode_record(record)?.identity_public;
            let binding = B64URL.decode(&record.binding).map_err(|_| CoreError::Serialization)?;
            crate::mls::contact_key_binding(&ik, &key, &binding)?;
        }
        Ok(self.state.ext.personas.len())
    }
}

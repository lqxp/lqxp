//! The household inside the client: the
//! authority device certifies the leaf keys its other devices ask for in
//! its 1:1 conversations, keeps the replay records with the state, logs
//! every certificate in key transparency (where the peer checks it), and
//! commits the certified device into the conversation. The new device asks
//! for the keys, joins each conversation from its Welcome, and asks again
//! for a certificate under our current contact key once the authority
//! device rotated it. Any device shares the household's Guichet
//! session, sends a new device the recent history, and lists the user's
//! devices.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;

use openmls::prelude::KeyPackage;
use zeroize::Zeroizing;

use super::direct::OwnCommit;
use super::state::{Contact, ContactState, GroupMeta, HouseholdDevice, JoinedLeaf, MessageStatus, SessionState};
use super::{Client, ClientEvent};
use crate::bundle::{self, Audience, BundleKind, ReplicaCount, ReplicaIndex};
use crate::household::cert::{verify_member_credential, DeviceRole};
use crate::household::enrol::{CertifyError, DeviceId, Enrollee, GroupId, Issuer, KeyEntry, KtEntry, Payload, Urgency};
use crate::household::group::{validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, HouseholdResult, Roster};
use crate::household::restore::{Replacement, Restorer};
use crate::household::sync::latest::{Extent, LatestList};
use crate::household::sync::{
    ConversationHistory, Imported, ImportedConversation, SessionShare, SyncMessage, Transfer, HISTORY_DAYS, MAX_TRANSFER_CONVERSATIONS,
    MAX_TRANSFER_MESSAGES, TRANSFER_FORMAT, TRANSFER_TTL_HOURS, TransferContact, transfer_waits,
};
use crate::backup::BackupContact;
use crate::mls::{CheckedWelcome, Provider};
use crate::model::{ContactKeyId, ConversationId, Day, HouseholdDeviceView, MessageRecord, NotSent};
use crate::sig::{IdentityKey, SLHDSA_PK_LEN};
use crate::{kdf, CoreError, Result};

/// A record as another device gets it: a badge code never leaves this one.
fn without_codes(mut record: MessageRecord) -> MessageRecord {
    record.erase_gift_codes();
    record
}

/// Longest device name kept, in bytes.
pub const MAX_DEVICE_NAME_LEN: usize = 64;
/// Most devices listed (display only; the household has no cap).
pub const MAX_HOUSEHOLD_DEVICES: usize = 1_024;

impl Client {
    /// The issuer with its saved records, holding the contact key of every
    /// conversation that has its own (conversations created before contact
    /// keys sign with the device and are never offered), and of every group
    /// whose key this device holds.
    pub(super) fn issuer(&self) -> Result<Issuer> {
        let mut issuer = match &self.state.ext.issuer_records {
            Some(text) => Issuer::from_records(&B64URL.decode(text).map_err(|_| CoreError::Serialization)?)?,
            None => Issuer::new(),
        };
        let device_key = self.identity_public()?;
        for contact in &self.state.contacts {
            if self.leaves.contains_key(&contact.id) {
                continue;
            }
            let signer = self.signer_for(&contact.id)?;
            let Ok(group_id) = <[u8; 32]>::try_from(contact.group_id.as_slice()) else {
                continue;
            };
            if signer.identity_public() == device_key {
                continue;
            }
            issuer.hold(GroupId::from_bytes(group_id), Roster::OneToOne, IdentityKey::from_bytes(&signer.record.identity_secret)?);
        }
        // The groups whose per-group contact key this device holds (not
        // those it joined as a household device).
        for g in &self.held_groups {
            let Ok(group_id) = <[u8; 32]>::try_from(g.device.id().as_slice()) else {
                continue;
            };
            if !g.contact_key.is_empty() {
                issuer.hold(GroupId::from_bytes(group_id), Roster::Group, IdentityKey::from_bytes(&g.contact_key)?);
            }
        }
        Ok(issuer)
    }

    /// The conversations offered to a new household device, as encoded
    /// payloads (one per batch).
    pub fn household_offer(&self) -> Result<Vec<Vec<u8>>> {
        self.issuer()?.conversations().iter().map(Payload::encode).collect()
    }

    /// Certifies the leaf keys a household device asked for (`request`, an
    /// encoded key request) and returns the encoded certificates.
    /// `requester` is that device's household signature key, as the
    /// household group authenticated its message. Each certificate is
    /// logged in key transparency before it is returned; a log that fails
    /// is counted and appended again by maintenance.
    pub async fn household_certify(&mut self, requester: &[u8], request: &[u8]) -> std::result::Result<Vec<u8>, CertifyError> {
        self.issue(requester, request, Issuer::certify).await
    }

    /// Certifies again, under the current contact key, the leaf keys a
    /// household device holds in conversations whose contact key rotated
    /// since (`request`, an encoded recertification request); it then
    /// updates its leaf with the new certificate. Logged as
    /// [`Self::household_certify`] does.
    pub async fn household_recertify(&mut self, requester: &[u8], request: &[u8]) -> std::result::Result<Vec<u8>, CertifyError> {
        self.issue(requester, request, Issuer::recertify).await
    }

    async fn issue(
        &mut self,
        requester: &[u8],
        request: &[u8],
        how: fn(&mut Issuer, DeviceId, &Payload, u32) -> std::result::Result<Payload, CertifyError>,
    ) -> std::result::Result<Vec<u8>, CertifyError> {
        let payload = Payload::decode(request).map_err(CertifyError::Core)?;
        let mut issuer = self.issuer().map_err(CertifyError::Core)?;
        let granted = how(&mut issuer, DeviceId::of_key(requester), &payload, self.today())?;
        // Saved before anything else: a restart must not certify a
        // replayed request again.
        self.state.ext.issuer_records = Some(B64URL.encode(issuer.records().map_err(CertifyError::Core)?));
        self.dirty = true;
        let Payload::Certificates(certs) = &granted else {
            return Err(CertifyError::Core(CoreError::Invalid));
        };
        for cert in certs {
            self.kt.devices_certified += 1;
            let contact_id = self.state.contacts.iter().find(|c| c.group_id == cert.group_id.as_bytes()).map(|c| c.id.clone());
            // Groups have no key transparency.
            if self.held_groups.iter().any(|g| g.device.id() == cert.group_id.as_bytes()) {
                continue;
            }
            let logged = match contact_id {
                Some(id) => self.kt_log_device_cert(&id, &cert.credential).await,
                None => Err(CoreError::NotFound),
            };
            if let Err(e) = logged {
                self.last_error = Some(format!("device certificate not logged yet: {e:?}"));
            }
        }
        granted.encode().map_err(CertifyError::Core)
    }

    /// Adds a device of our household to a 1:1: its KeyPackage must carry
    /// a certificate of our contact key for this conversation, valid
    /// today. The commit travels like a self update; the returned Welcome
    /// lets the device join once the feed orders the commit.
    pub async fn household_add_device(&mut self, contact_id: &str, key_package: &[u8]) -> Result<Vec<u8>> {
        let group_id = self.state.contacts.iter().find(|c| c.id == contact_id).map(|c| c.group_id.clone()).ok_or(CoreError::NotFound)?;
        let (kp, seen) = validate_key_package(&self.provider, key_package, Roster::OneToOne, &group_id, self.today()).map_err(|_| CoreError::UntrustedKey)?;
        if !kdf::ct_eq(&seen.owner, &self.own_key_for(contact_id)?) {
            return Err(CoreError::ForeignIdentity);
        }
        self.commit_own_leaf(contact_id, OwnCommit::AddDevice(Box::new(kp))).await?.ok_or(CoreError::Invalid)
    }

    /// The MLS group of a 1:1, as this device holds it (tests).
    #[cfg(feature = "hostile")]
    pub fn direct_group(&self, contact_id: &str) -> Result<crate::mls::Group> {
        let contact = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?;
        crate::mls::Group::load(&self.provider, &contact.group_id)
    }

    /// Commits the removal of the device at `leaf` from a 1:1, whoever it
    /// belongs to (tests: a hostile contact).
    #[cfg(feature = "hostile")]
    pub async fn remove_direct_leaf(&mut self, contact_id: &str, leaf: u32) -> Result<()> {
        let key = self.direct_group(contact_id)?.leaf_signature_key(leaf).ok_or(CoreError::NotFound)?;
        self.commit_own_leaf(contact_id, OwnCommit::RemoveDevice(kdf::sha256(&[&key]))).await.map(drop)
    }

    /// Sends `commit`, whatever its bytes, the way a commit travels
    /// (tests: a hostile contact).
    #[cfg(feature = "hostile")]
    pub async fn post_direct_commit(&mut self, contact_id: &str, commit: &[u8]) -> Result<()> {
        let sealed = crate::envelope::seal_object(commit)?;
        self.object_put(&sealed, super::messaging::OBJECT_TTL_HOURS, super::messaging::COMMIT_MAX_READS).await?;
        let pointer = crate::proto::encode(&super::messaging::ref_to_msg(&sealed.reference));
        self.send_app(contact_id, crate::model::ContentType::HandshakeObject, pointer, None).await.map(drop)
    }

    /// Commits the add of any certified KeyPackage to a 1:1, whoever it
    /// belongs to (tests: a hostile contact).
    #[cfg(feature = "hostile")]
    pub async fn add_direct_device(&mut self, contact_id: &str, key_package: &[u8]) -> Result<Vec<u8>> {
        let group_id = self.direct_group(contact_id)?.id();
        let (kp, _) = validate_key_package(&self.provider, key_package, Roster::OneToOne, &group_id, self.today()).map_err(|_| CoreError::UntrustedKey)?;
        self.commit_own_leaf(contact_id, OwnCommit::AddDevice(Box::new(kp))).await?.ok_or(CoreError::Invalid)
    }

    /// Adds a device of our household to a group of any kind: its
    /// KeyPackage must carry a certificate of our contact key for this
    /// group, valid today. Its invitation comes from
    /// [`Self::group_invitations`] once the feed ordered the commit.
    ///
    /// # Errors
    /// `ForeignIdentity` for a device certified by another key,
    /// `UntrustedKey` for a KeyPackage that does not validate.
    pub async fn household_add_group_device(&mut self, conversation: ConversationId, key_package: &[u8]) -> Result<()> {
        let held = self.held(conversation)?;
        let own = IdentityKey::from_bytes(&held.contact_key)?.public();
        let group_id = held.device.id();
        let (_, seen) = validate_key_package(&self.provider, key_package, Roster::Group, &group_id, self.today()).map_err(|_| CoreError::UntrustedKey)?;
        if !kdf::ct_eq(&seen.owner, &own) {
            return Err(CoreError::ForeignIdentity);
        }
        self.add_group_members(conversation, &[key_package.to_vec()]).await
    }

    /// New device: joins a group its household offered, from the
    /// invitation of the authority device's add, with the leaf certified
    /// for it. The group's contact key stays on the authority device.
    pub async fn household_join_group(&mut self, invitation: &[u8], name: &str) -> Result<ConversationId> {
        let group_id: [u8; 32] = invitation.get(..32).and_then(|g| g.try_into().ok()).ok_or(CoreError::Invalid)?;
        let id = GroupId::from_bytes(group_id);
        let leaf = self.enrollee.as_ref().and_then(|e| e.leaf(&id)).ok_or(CoreError::State("no leaf asked for"))?;
        leaf.store(&self.provider)?;
        let copy = DeviceLeaf::restore(&self.provider, leaf.signature_public(), leaf.identity().to_vec())?;
        // A failed fetch leaves the enrolled leaf available for the retry.
        let conversation = self.join_group_as(invitation, name, copy, Vec::new()).await?;
        if let Some(enrollee) = self.enrollee.as_mut() {
            drop(enrollee.take_leaf(&id));
        }
        self.save_enrolment()?;
        Ok(conversation)
    }

    /// Key-transparency state of a 1:1 for the household device being
    /// added to it (an encoded payload, sent with its Welcome).
    pub fn household_transparency(&self, contact_id: &str) -> Result<Vec<u8>> {
        let contact = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?;
        let group_id = GroupId::from_bytes(contact.group_id.as_slice().try_into().map_err(|_| CoreError::Invalid)?);
        let kt = self.state.ext.kt.iter().find(|k| k.contact_id == contact_id).ok_or(CoreError::NotFound)?;
        let key = super::kt::decode_key(kt)?;
        let own = if kt.own_keys.is_empty() { vec![self.own_key_for(contact_id)?] } else { kt.own_keys.clone() };
        let peer = if kt.peer_keys.is_empty() { vec![contact.peer_ik] } else { kt.peer_keys.clone() };
        Payload::Transparency(vec![KtEntry { group_id, key: *key, role: kt.role, own, peer }]).encode()
    }

    /// New device: asks for a leaf key in each conversation the household
    /// offered (`offers`, encoded payloads); returns the encoded requests.
    /// The drawn keys are kept with the state until [`Self::household_join`]
    /// (a restart in between continues the enrolment); a new call drops
    /// the keys of the previous one.
    pub fn household_enrol(&mut self, offers: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
        let offers = offers.iter().map(|o| Payload::decode(o)).collect::<Result<Vec<_>>>()?;
        let (enrollee, requests) = Enrollee::request(&offers)?;
        if let Some(old) = self.enrollee.replace(enrollee) {
            old.forget(&self.provider)?;
        }
        self.save_enrolment()?;
        requests.iter().map(Payload::encode).collect()
    }

    pub(super) fn save_enrolment(&mut self) -> Result<()> {
        self.state.ext.enrolment = match &self.enrollee {
            Some(e) => Some(e.record(&self.provider)?),
            None => None,
        };
        self.dirty = true;
        Ok(())
    }

    /// New device: takes the certificates the authority device returned
    /// and returns one KeyPackage per certified conversation (encoded
    /// payloads), for the device that adds us.
    pub fn household_enrolled(&mut self, certificates: &[u8]) -> Result<Vec<Vec<u8>>> {
        let payload = Payload::decode(certificates)?;
        let today = self.today();
        let enrollee = self.enrollee.as_mut().ok_or(CoreError::State("no enrolment"))?;
        enrollee.accept(&payload, today).map_err(|_| CoreError::UntrustedKey)?;
        let kps = enrollee.key_packages(&self.provider)?;
        self.save_enrolment()?;
        kps.iter().map(Payload::encode).collect()
    }

    /// New device: joins a 1:1 from the Welcome of the commit that added
    /// us, with its key-transparency state (`transparency`, from
    /// [`Self::household_transparency`]). Every device in it must belong
    /// to our current contact key or the contact's, and our leaf must be
    /// the one certified for us. Returns the new contact id.
    pub fn household_join(&mut self, welcome: &[u8], transparency: &[u8]) -> Result<String> {
        let Payload::Transparency(entries) = Payload::decode(transparency)? else {
            return Err(CoreError::Invalid);
        };
        // Staging a Welcome deletes the KeyPackage it opens with: a Welcome
        // refused below must stay joinable with the right state, so it is
        // checked first on a copy of the MLS storage.
        let scratch = crate::mls::Provider::from_bytes(&zeroize::Zeroizing::new(self.provider.to_bytes()?))?;
        let checked = CheckedWelcome::new(&scratch, welcome, self.today())?;
        let raw_id = checked.group_id();
        let group_id = GroupId::from_bytes(raw_id.as_slice().try_into().map_err(|_| CoreError::Invalid)?);
        let entry = entries.into_iter().find(|e| e.group_id == group_id).ok_or(CoreError::NotFound)?;
        let (own, peer) = match (entry.own.last(), entry.peer.last()) {
            (Some(own), Some(peer)) => (*own, *peer),
            _ => return Err(CoreError::Invalid),
        };
        let ours_or_theirs = |k: &[u8; 32]| kdf::ct_eq(k, &own) || kdf::ct_eq(k, &peer);
        if !checked.members.iter().all(|(_, id)| ours_or_theirs(&id.ik_public))
            || !checked.members.iter().any(|(_, id)| kdf::ct_eq(&id.ik_public, &peer))
        {
            return Err(CoreError::UntrustedKey);
        }
        if self.state.contacts.iter().any(|c| c.group_id == raw_id || kdf::ct_eq(&c.peer_ik, &peer)) {
            return Err(CoreError::State("conversation already here"));
        }
        let leaf = self.enrollee.as_mut().and_then(|e| e.take_leaf(&group_id)).ok_or(CoreError::State("no leaf asked for"))?;
        let group = CheckedWelcome::new(&self.provider, welcome, self.today())?.join(&self.provider)?;
        if group.leaf_signature_key(group.own_leaf()).as_deref() != Some(leaf.signature_public()) {
            return Err(CoreError::UntrustedKey);
        }
        leaf.store(&self.provider)?;
        let contact_id = super::messaging::message_id(&kdf::random()?);
        let now = self.now();
        self.approve_brought_key(&contact_id, &peer, entry.peer.len());
        self.state.contacts.push(Contact {
            id: contact_id.clone(),
            group_id: raw_id.clone(),
            peer_ik: peer,
            display_name: String::new(),
            verified: false,
            state: ContactState::Active,
            created_ms: now,
        });
        self.state.groups.push(GroupMeta {
            group_id: raw_id.clone(),
            contact_id: contact_id.clone(),
            epoch: group.epoch(),
            sent: 0,
            pending_commit_label: None,
            msgs_since_update: 0,
            last_update_ms: now,
            seen_ids: std::collections::VecDeque::new(),
            epochs: Vec::new(),
        });
        // Its side with it: without one no message of it can be named.
        self.kt_track_joined(&contact_id, &entry.key, entry.role, entry.own, entry.peer)?;
        self.state.ext.joined.push(JoinedLeaf {
            contact_id: contact_id.clone(),
            signature_public: leaf.signature_public().to_vec(),
            credential: leaf.identity().to_vec(),
        });
        self.leaves.insert(contact_id.clone(), leaf);
        self.save_enrolment()?;
        self.ensure_epoch(&raw_id, &group)?;
        self.entry_maps.clear();
        self.dirty = true;
        if let Err(e) = self.merge_imported_history() {
            self.last_error = Some(format!("imported history not shown: {e:?}"));
        }
        self.push_event(ClientEvent::ContactAdded { contact_id: contact_id.clone() });
        Ok(contact_id)
    }

    /// Household device: asks for our leaf in a joined conversation to be
    /// certified again under our current contact key, after the authority
    /// device rotated it. Returns the encoded request.
    pub fn household_recertify_request(&self, contact_id: &str) -> Result<Vec<u8>> {
        let leaf = self.leaves.get(contact_id).ok_or(CoreError::NotFound)?;
        let group_id = self.state.contacts.iter().find(|c| c.id == contact_id).map(|c| c.group_id.clone()).ok_or(CoreError::NotFound)?;
        let group_id = GroupId::from_bytes(group_id.as_slice().try_into().map_err(|_| CoreError::Invalid)?);
        Payload::Recertify(vec![KeyEntry { group_id, device_key: leaf.signature_public().to_vec() }]).encode()
    }

    /// Household device: takes the new certificate of our leaf (`granted`,
    /// the authority device's answer) and commits it in the conversation;
    /// the contact then holds our leaf under the current key. The
    /// certificate must be for our leaf key, this conversation and our
    /// current contact key.
    pub async fn household_recertified(&mut self, contact_id: &str, granted: &[u8]) -> Result<()> {
        let Payload::Certificates(certs) = Payload::decode(granted)? else {
            return Err(CoreError::Invalid);
        };
        let own = self.own_key_for(contact_id)?;
        let today = self.today();
        let group_id = self.state.contacts.iter().find(|c| c.id == contact_id).map(|c| c.group_id.clone()).ok_or(CoreError::NotFound)?;
        let leaf = self.leaves.get_mut(contact_id).ok_or(CoreError::NotFound)?;
        let cert = certs.iter().find(|c| c.group_id.as_bytes()[..] == group_id[..]).ok_or(CoreError::NotFound)?;
        let seen = verify_member_credential(&cert.credential, leaf.signature_public(), &group_id, today).map_err(|_| CoreError::UntrustedKey)?;
        if !kdf::ct_eq(&seen.contact_key, &own) || seen.role != DeviceRole::Ordinary {
            return Err(CoreError::UntrustedKey);
        }
        leaf.recertify(cert.credential.clone());
        if let Some(j) = self.state.ext.joined.iter_mut().find(|j| j.contact_id == contact_id) {
            j.credential.clone_from(&cert.credential);
        }
        self.dirty = true;
        self.commit_own_leaf(contact_id, OwnCommit::Recertify).await.map(drop)
    }

    /// The household's Guichet session as a household message, for the
    /// other devices: the Guichet then sees one session for the household
    /// and never learns how many devices use it.
    pub fn household_session(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        // Shared, it is the household's: this device never ends it.
        if self.state.ext.unshared_session.take().is_some() {
            self.dirty = true;
        }
        let session = self.state.session.as_ref().ok_or(CoreError::NotLoggedIn)?;
        let login = self.state.login.clone().ok_or(CoreError::NotLoggedIn)?;
        SyncMessage::Session(SessionShare { login, id: session.id, seed: Zeroizing::new(session.seed), expires_ms: session.expires_ms }).encode()
    }

    /// Takes the session another household device sent (`message`, as the
    /// household group delivered it) in place of this device's own. A
    /// session this device logged in with and never shared is ended at the
    /// Guichet first, so the Guichet keeps one session for the household;
    /// if that fails nothing changes and the call can be repeated.
    pub async fn adopt_household_session(&mut self, message: &[u8]) -> Result<()> {
        let SyncMessage::Session(share) = SyncMessage::decode(message)? else {
            return Err(CoreError::Invalid);
        };
        let own = self.state.session.clone().filter(|s| self.state.ext.unshared_session == Some(s.id) && s.id != share.id);
        if let Some(own) = own {
            let mut rpc = self.guichet().await?;
            let ended = self.end_session_on(&mut rpc, &own).await;
            rpc.close().await;
            ended?;
        }
        self.state.ext.unshared_session = None;
        // An ordinary household device does not rotate the session the
        // others hold too, and still does not if it later leaves
        // the household.
        self.state.ext.session_rotate_at = 0;
        self.state.ext.session_not_mine = true;
        self.state.ext.pending_rotation = None;
        self.state.session = Some(SessionState { id: share.id, seed: *share.seed, expires_ms: share.expires_ms });
        let new_login = self.state.login.replace(share.login.clone()).as_ref() != Some(&share.login);
        if new_login && self.awaits_transferred_settings() {
            // Until the transfer brings the household's settings.
            self.strict_until_asked();
        }
        self.dirty = true;
        Ok(())
    }

    /// New key and id for the household session (after every device
    /// removal, and at a random time inside its lifetime); returns
    /// the household message that gives it to the devices that stay. A
    /// removed device that kept the old one is refused by the Guichet
    /// from now on.
    pub async fn rotate_household_session(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let mut rpc = self.guichet().await?;
        let result = self.rotate_session_on(&mut rpc).await;
        rpc.close().await;
        result?;
        self.household_session()
    }

    /// Uploads, for a new device of the household, the address book, the
    /// account settings and the last [`HISTORY_DAYS`] days of every
    /// conversation, as a chunked bundle under a fresh key; returns the
    /// household message that carries the key and the manifest. `source`
    /// names this device on the other one.
    ///
    /// The chunks go up at a random time within ten minutes and at
    /// 2 MiB a minute at most, unless `urgency` is `Now`.
    pub async fn household_transfer(&mut self, source: &str, urgency: Urgency) -> Result<Zeroizing<Vec<u8>>> {
        let now = self.now();
        let transfer = self.transfer_content(source)?;
        let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: TRANSFER_TTL_HOURS };
        let sealed = bundle::seal(BundleKind::History, &transfer.encode()?, audience, now).map_err(bundle_error)?;
        let waits = transfer_waits(sealed.chunks.len(), bundle::CHUNK_LEN, urgency)?;
        for (chunk, wait) in sealed.chunks.iter().zip(waits) {
            if wait > 0 {
                self.platform.sleep(wait).await;
            }
            crate::seams::Poste::chunk_put(self, chunk, sealed.ttl_hours).await?;
        }
        let carried = sealed.carried(ReplicaIndex::new(0)).map_err(bundle_error)?;
        SyncMessage::Transfer(carried).encode()
    }

    /// What a transfer carries: the address book, the account settings
    /// and the last [`HISTORY_DAYS`] days of every conversation.
    pub(super) fn transfer_content(&self, source: &str) -> Result<Transfer> {
        let now = self.now();
        // Only this device can send what waits here, and a message marked
        // not sent is not what the contact has.
        let there = |m: &MessageRecord| m.status != MessageStatus::Pending && self.not_sent(&m.id) != Some(NotSent::Message);
        let history = self
            .state
            .contacts
            .iter()
            .take(MAX_TRANSFER_CONVERSATIONS)
            .map(|c| ConversationHistory { peer_key: c.peer_ik, messages: self.messages(&c.id).into_iter().filter(&there).map(without_codes).collect() })
            .collect();
        Transfer {
            format: TRANSFER_FORMAT,
            source: source.to_owned(),
            display_name: self.state.display_name.clone(),
            profile: self.backup_profile(),
            settings: self.state.ext.settings,
            contacts: self.address_book()?.iter().map(TransferContact::from).collect(),
            blocked: self.state.ext.blocked.iter().map(|b| b.peer_key).collect(),
            history,
            latest: LatestList::new(&self.latest_entries(true)?)?,
        }
        .bounded(now.saturating_sub(HISTORY_DAYS * 86_400_000))
    }

    /// Fetches and applies a transfer another household device sent
    /// (`message`, as the household group delivered it): contacts and
    /// blocked keys this device lacks, the account settings
    /// ([`Self::take_transferred_settings`]), and the history, marked as imported from `source`: in the messages of each
    /// 1:1 this device joined, kept apart for the others until it joins
    /// them.
    pub async fn household_import(&mut self, message: &[u8]) -> Result<Imported> {
        let (SyncMessage::Transfer(carried) | SyncMessage::TransferTo { carried, .. }) = SyncMessage::decode(message)? else {
            return Err(CoreError::Invalid);
        };
        let now = self.now();
        let bytes = bundle::receive(self, &carried, BundleKind::History, now).await.map_err(bundle_error)?;
        let transfer = Transfer::decode(&bytes)?;
        let contacts: Vec<BackupContact> = transfer.contacts.iter().map(BackupContact::from).collect();
        self.take_address_book(&contacts, &transfer.blocked);
        self.take_transferred_settings(transfer.settings);
        if self.state.display_name.is_empty() && !transfer.display_name.is_empty() {
            self.take_own_profile(&transfer.display_name, &transfer.profile);
        }
        self.take_latest_list(Extent::Everything, &transfer.latest);
        let mut messages = 0;
        for h in transfer.history {
            messages += h.messages.len();
            let list = &mut self.state.ext.imported_history;
            let at = match list.iter().position(|c| c.peer_key == h.peer_key) {
                Some(at) => at,
                None if list.len() >= MAX_TRANSFER_CONVERSATIONS => return Err(CoreError::TooLarge),
                None => {
                    list.push(ImportedConversation { peer_key: h.peer_key, source: transfer.source.clone(), messages: Vec::new() });
                    list.len() - 1
                }
            };
            // the history of a 1:1 not joined yet waits in the
            // state blob (bounded by MAX_TRANSFER_LEN).
            let kept = &mut list[at];
            kept.source.clone_from(&transfer.source);
            for m in h.messages {
                if !kept.messages.iter().any(|k| k.id == m.id) {
                    kept.messages.push(m);
                }
            }
            kept.messages.sort_by_key(|m| m.committed_at_ms.unwrap_or(m.sent_at_ms));
            let extra = kept.messages.len().saturating_sub(MAX_TRANSFER_MESSAGES);
            kept.messages.drain(..extra);
        }
        self.merge_imported_history()?;
        self.dirty = true;
        Ok(Imported { source: transfer.source, contacts: transfer.contacts.len(), messages })
    }

    /// History imported from another household device for the
    /// conversation with `peer_key`, oldest first, while this device has
    /// not joined that conversation ([`Self::imported_history_view`] then).
    #[must_use]
    pub fn imported_history(&self, peer_key: &[u8; 32]) -> Option<&ImportedConversation> {
        self.state.ext.imported_history.iter().find(|c| c.peer_key == *peer_key)
    }

    /// Processes one message of a multi-device group. A commit that
    /// replaced every leaf of a contact key by a restored device raises
    /// [`ClientEvent::ContactRestored`] for the user to see.
    pub fn process_device_group(&mut self, provider: &Provider, group: &mut DeviceGroup, message: &[u8]) -> HouseholdResult<GroupEvent> {
        let event = group.process(provider, message, self.today())?;
        if let GroupEvent::CommitMerged { restored, .. } = &event {
            for key in restored {
                self.contact_restored(key);
            }
        }
        Ok(event)
    }

    /// Commits a restore this device checked with `restorer` (the contact
    /// key's lost leaves out, its new leaf in) and raises
    /// [`ClientEvent::ContactRestored`].
    pub fn commit_restore(
        &mut self,
        restorer: &mut Restorer,
        provider: &Provider,
        group: &mut DeviceGroup,
        leaf: &DeviceLeaf,
        key_package: KeyPackage,
        old: Vec<u32>,
    ) -> Result<Replacement> {
        let replacement = restorer.replace(provider, group, leaf, key_package, old)?;
        self.contact_restored(&replacement.contact_key);
        Ok(replacement)
    }

    fn contact_restored(&mut self, contact_key: &[u8; SLHDSA_PK_LEN]) {
        let id = ContactKeyId::from_bytes(kdf::sha256(&[contact_key.as_slice()]));
        self.push_event(ClientEvent::ContactRestored { contact_key: id.to_text() });
    }

    /// Records one of the user's devices (on pairing, or when the device
    /// learns its own household key); the same key again renames it.
    pub fn note_household_device(&mut self, signature_key: &[u8], name: &str, this_device: bool) -> Result<()> {
        if name.is_empty() || name.len() > MAX_DEVICE_NAME_LEN {
            return Err(CoreError::Invalid);
        }
        let key_hash = kdf::sha256(&[signature_key]);
        let added_day = self.today();
        let list = &mut self.state.ext.household_devices;
        match list.iter().position(|d| d.key_hash == key_hash) {
            Some(at) => name.clone_into(&mut list[at].name),
            None if list.len() >= MAX_HOUSEHOLD_DEVICES => return Err(CoreError::TooLarge),
            None => list.push(HouseholdDevice { key_hash, name: name.to_owned(), added_day, this_device }),
        }
        self.dirty = true;
        self.push_event(ClientEvent::DevicesChanged);
        Ok(())
    }

    /// Forgets a device removed from the household.
    pub fn forget_household_device(&mut self, signature_key: &[u8]) {
        let key_hash = kdf::sha256(&[signature_key]);
        self.state.ext.household_devices.retain(|d| d.key_hash != key_hash);
        self.dirty = true;
        self.push_event(ClientEvent::DevicesChanged);
    }

    /// The user's devices, in the order they were added.
    #[must_use]
    pub fn household_devices(&self) -> Vec<HouseholdDeviceView> {
        self.state
            .ext
            .household_devices
            .iter()
            .map(|d| HouseholdDeviceView { id: B64URL.encode(d.key_hash), name: d.name.clone(), added_day: Day(d.added_day), this_device: d.this_device })
            .collect()
    }
}

fn bundle_error(e: bundle::BundleError) -> CoreError {
    match e {
        bundle::BundleError::Poste(e) => e,
        bundle::BundleError::Missing => CoreError::NotFound,
        bundle::BundleError::TooLarge => CoreError::TooLarge,
        _ => CoreError::AuthFailed,
    }
}

//! Sending in a conversation: application messages, profile, self updates (commits as objects).


use super::state::{
    DepositKind, MessageStatus, OutgoingMessage,
};
use super::Client;
use crate::envelope::{
    seal_object, ENVELOPE_PAYLOAD_MAX,
};
use crate::mls::Group;
use crate::content;
use crate::message_id::{message_id, MessageAuthor, NewMessage};
use crate::model::{Author, ContentType, ConversationId, MessageFlags, MessageId, MessageRecord, SentId, Seq, StoredContent, Text, TextFormat};
use crate::proto;
use crate::tokens::Context;
use crate::{kdf, CoreError, Result};
use super::messaging::*;

impl Client {
    // ---- sending -------------------------------------------------------------

    /// Draws the id of a new message of ours in `conversation` and names it
    /// at once: every message we show or refer to starts here.
    pub(super) fn new_message(&mut self, conversation: ConversationId) -> Result<NewMessage> {
        #[cfg(any(test, feature = "hostile"))]
        let chosen = self.next_sent_id.take();
        #[cfg(not(any(test, feature = "hostile")))]
        let chosen = None;
        let sent = chosen.map_or_else(SentId::draw, Ok)?;
        let id = match self.held(conversation) {
            Ok(g) => g.device.message_id(g.device.own_member().map_err(super::groups::group_error)?, sent),
            Err(_) => {
                let contact_id = conversation.to_text();
                let contact = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?;
                message_id(&contact.group_id, self.side_of(&contact_id, Author::Me)?, sent)
            }
        };
        Ok(NewMessage { sent, id })
    }

    /// The side of a 1:1 `author` is on. Every 1:1 has one: it comes with
    /// the invitation, the household's Welcome or the backup.
    pub(super) fn side_of(&self, contact_id: &str, author: Author) -> Result<MessageAuthor> {
        let role = self.own_role(contact_id)?;
        Ok(MessageAuthor::Side(if author == Author::Me { role } else { role.peer() }))
    }

    /// Our side of a 1:1.
    pub(super) fn own_role(&self, contact_id: &str) -> Result<crate::translog::KtRole> {
        self.state.ext.kt.iter().find(|k| k.contact_id == contact_id).map(|k| k.role).ok_or(CoreError::State("conversation without sides"))
    }

    /// Our next message is sent under `sent`, as a modified client that
    /// copies an id would.
    #[cfg(any(test, feature = "hostile"))]
    pub fn send_next_under(&mut self, sent: SentId) {
        self.next_sent_id = Some(sent);
    }

    pub(super) fn feed_head(&self) -> Option<proto::FeedHead> {
        self.verifier.state().last.as_ref().map(|cp| proto::FeedHead {
            feed_id: cp.feed_id,
            epoch: cp.epoch,
            tree_size: cp.tree_size,
            root: cp.root.to_vec(),
        })
    }

    /// Encrypts an application message for a contact and deposits it.
    /// Returns its message id (what names it, not the id sent).
    pub(super) async fn send_app(
        &mut self,
        contact_id: &str,
        content_type: ContentType,
        body: Vec<u8>,
        commit: Option<Vec<u8>>,
    ) -> Result<[u8; 16]> {
        let new = self.new_message(Self::conversation_of(contact_id)?)?;
        self.send_app_as(contact_id, content_type, body, commit, new).await?;
        Ok(*new.id.as_bytes())
    }

    /// As [`Self::send_app`], under a message id chosen earlier (an
    /// attachment shown before its upload ends).
    pub(super) async fn send_app_as(
        &mut self,
        contact_id: &str,
        content_type: ContentType,
        body: Vec<u8>,
        commit: Option<Vec<u8>>,
        message: NewMessage,
    ) -> Result<()> {
        let schema = content::body_schema(content_type).ok_or(CoreError::Invalid)?;
        self.send_app_schema(contact_id, content_type, schema, body, commit, message).await
    }

    /// As [`Self::send_app_as`], with a body schema that depends on the
    /// content (a marked text, a feature type).
    pub(super) async fn send_app_schema(
        &mut self,
        contact_id: &str,
        content_type: ContentType,
        content_schema: u16,
        body: Vec<u8>,
        commit: Option<Vec<u8>>,
        message: NewMessage,
    ) -> Result<()> {
        let group_id = self
            .state
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .map(|c| c.group_id.clone())
            .ok_or(CoreError::NotFound)?;
        let msg = OutgoingMessage {
            group_id,
            contact_id: contact_id.to_owned(),
            content_type,
            content_schema,
            body,
            msg_id: *message.id.as_bytes(),
            sent: Some(message.sent),
            sent_at_ms: self.now(),
        };
        // Messages left unencrypted by an older state go first (creation
        // order).
        if commit.is_none() {
            Box::pin(self.release_held()).await?;
        }
        Box::pin(self.seal_app(msg, commit)).await
    }

    /// Encrypts and deposits the messages an older state left unencrypted,
    /// in creation order. Those of a conversation that is gone are dropped.
    pub(super) async fn release_held(&mut self) -> Result<()> {
        if self.state.ext.held.is_empty() {
            return Ok(());
        }
        let held = std::mem::take(&mut self.state.ext.held);
        self.dirty = true;
        // Those of a contact whose new key is not confirmed stay.
        let (waiting, held): (Vec<_>, Vec<_>) = held.into_iter().partition(|m| self.may_write_to(&m.contact_id).is_err());
        self.state.ext.held = waiting;
        let mut held = held.into_iter();
        while let Some(msg) = held.next() {
            if self.state.groups.iter().all(|g| g.group_id != msg.group_id) {
                continue;
            }
            if let Err(e) = Box::pin(self.seal_app(msg.clone(), None)).await {
                self.state.ext.held.splice(0..0, std::iter::once(msg).chain(held));
                return Err(e);
            }
        }
        Ok(())
    }

    async fn seal_app(&mut self, msg: OutgoingMessage, commit: Option<Vec<u8>>) -> Result<()> {
        if commit.is_none() {
            self.may_write_to(&msg.contact_id)?;
        }
        let queued = msg.clone();
        let OutgoingMessage {
            group_id,
            contact_id,
            content_type,
            content_schema,
            body,
            msg_id,
            sent,
            sent_at_ms,
        } = msg;
        let app = content::app_message(
            content_type,
            content_schema,
            body,
            &MessageId::from_bytes(sent.map_or(msg_id, |s| *s.as_bytes())),
            sent_at_ms,
            self.feed_head(),
            self.log_head_msg(),
        );
        // A waiting receipt rides on any other message of the
        // conversation instead of leaving alone.
        let carried = match (&commit, content_type) {
            (None, t) if t != ContentType::ReadReceipt => ConversationId::from_text(&contact_id).ok().and_then(|c| self.take_due_receipt(c)),
            _ => None,
        };
        let app = match carried {
            Some(r) => content::with_receipt(app, &r),
            None => app,
        };
        if commit.is_none() {
            self.note_queued(queued);
        }
        let kind = match (commit.is_some(), content_type) {
            (true, _) => DepositKind::Commit { group_id: group_id.clone() },
            (false, ContentType::Profile | ContentType::ProfileExtra) => DepositKind::Profile,
            (false, ContentType::ReadReceipt) => DepositKind::Receipt { conversation: Self::conversation_of(&contact_id)? },
            (false, _) => DepositKind::Message { msg_id },
        };
        self.seal_and_deposit(group_id, &contact_id, app, kind, sent_at_ms).await
    }

    /// Encrypts an `AppMessage` in the group's current epoch, numbered with
    /// our counter in it, and deposits it (or queues it until a token or the
    /// network is back).
    async fn seal_and_deposit(
        &mut self,
        group_id: Vec<u8>,
        contact_id: &str,
        mut app: proto::AppMessage,
        kind: DepositKind,
        sent_at_ms: u64,
    ) -> Result<()> {
        app.counter = self.state.groups.iter().find(|g| g.group_id == group_id).ok_or(CoreError::NotFound)?.sent;
        app.accepts = self.own_accepts(Some(Self::conversation_of(contact_id)?));
        let app = proto::encode(&app);
        // Token first: a failure must not consume ratchet state. Without a
        // token the deposit is queued until a background refill.
        let entry = match self.take_token_entry(Context::Deposit).await {
            Ok(entry) => entry,
            Err(CoreError::NoToken) => super::state::StoredToken {
                context: Context::Deposit.code(),
                day: self.today(),
                token: Vec::new(),
            },
            Err(e) => return Err(e),
        };
        let mut group = Group::load(&self.provider, &group_id)?;
        let device = self.leaf_signer_for(contact_id)?;
        let mls = match group.encrypt(&self.provider, device, &app) {
            Ok(m) if m.len() <= ENVELOPE_PAYLOAD_MAX => m,
            Ok(_) => {
                self.give_back_token(entry);
                return Err(CoreError::TooLarge);
            }
            Err(e) => {
                self.give_back_token(entry);
                return Err(e);
            }
        };
        let epoch = self.current_keys(&group_id, &group)?.epoch;
        let seal = super::state::SealRef::Group { group_id: group_id.clone(), epoch };
        let meta = self.state.group_mut(&group_id).ok_or(CoreError::NotFound)?;
        meta.sent += 1;
        if !matches!(kind, DepositKind::Commit { .. }) {
            meta.msgs_since_update = meta.msgs_since_update.saturating_add(1);
        }
        self.dirty = true;
        self.queue_deposit(seal, mls, kind, entry.token.clone(), sent_at_ms).await?;
        Ok(())
    }

    /// Sends an application message (schema 1) of any content type and
    /// body schema, as a newer client would. Server builds only: for tests
    /// of how a client treats content it does not know.
    #[cfg(feature = "server")]
    pub async fn send_content(&mut self, contact_id: &str, code: u16, schema: u16, body: Vec<u8>) -> Result<[u8; 16]> {
        let group_id = self
            .state
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .map(|c| c.group_id.clone())
            .ok_or(CoreError::NotFound)?;
        let new = self.new_message(Self::conversation_of(contact_id)?)?;
        let msg_id = *new.id.as_bytes();
        let sent_at_ms = self.now();
        let app = proto::AppMessage {
            schema: proto::APP_SCHEMA,
            body,
            msg_id: new.sent.as_bytes().to_vec(),
            sent_at_ms,
            feed_head: None,
            log_head: None,
            content_code: u32::from(code),
            content_schema: u32::from(schema),
            counter: 0,
            receipt: None,
            accepts: 0,
        };
        let kind = if code == ContentType::ReadReceipt.code() {
            DepositKind::Receipt { conversation: Self::conversation_of(contact_id)? }
        } else {
            DepositKind::Message { msg_id }
        };
        self.seal_and_deposit(group_id, contact_id, app, kind, sent_at_ms).await?;
        Ok(msg_id)
    }

    /// Current MLS epoch of a conversation. Server builds only: for tests
    /// that write call messages by hand.
    #[cfg(feature = "server")]
    pub fn conversation_epoch(&self, contact_id: &str) -> Result<u64> {
        let group_id = self
            .state
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .map(|c| c.group_id.clone())
            .ok_or(CoreError::NotFound)?;
        Ok(Group::load(&self.provider, &group_id)?.epoch())
    }

    /// Sends a text message. Returns the message id.
    pub async fn send_text(&mut self, contact_id: &str, text: &str) -> Result<String> {
        Ok(self.send_reply(contact_id, text, None).await?.to_text())
    }

    /// Sends a text answering `reply_to`, a message of the same
    /// conversation (`NotFound` otherwise); the reply joins that message's
    /// thread.
    pub async fn send_reply(&mut self, contact_id: &str, text: &str, reply_to: Option<MessageId>) -> Result<MessageId> {
        self.send_formatted(contact_id, text, TextFormat::Plain, reply_to, MessageFlags::default()).await
    }

    /// As [`Self::send_reply`], the text being plain or Markdown, with the
    /// sender's marks.
    pub(super) async fn send_formatted(
        &mut self,
        contact_id: &str,
        text: &str,
        format: TextFormat,
        reply_to: Option<MessageId>,
        flags: MessageFlags,
    ) -> Result<MessageId> {
        if text.is_empty() || text.len() > MAX_TEXT_BYTES {
            return Err(CoreError::TooLarge);
        }
        if self.is_blocked(contact_id) {
            return Err(CoreError::Blocked);
        }
        let group_id = self
            .state
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .map(|c| c.group_id.clone())
            .ok_or(CoreError::NotFound)?;
        let conversation = Self::conversation_of(contact_id)?;
        let thread_root = match reply_to {
            Some(target) => Some(self.thread_of(conversation, &target).ok_or(CoreError::NotFound)?),
            None => None,
        };
        let content = Text {
            body: text.to_owned(),
            format,
            reply_to,
            thread_root,
            mentions: Vec::new(),
            everyone: false,
            flags,
        };
        let now = self.now();
        // Stored before the network call so a failure still shows it.
        // A Markdown text travels in the schema that carries a format.
        let new = self.new_message(conversation)?;
        let (id, msg_id) = (new.id, *new.id.as_bytes());
        let schema = content::text_schema(&content);
        self.send_app_schema(contact_id, ContentType::Text, schema, content::text_body(&content), None, new).await?;
        let status_now = self
            .state
            .pending
            .iter()
            .find(|p| p.kind == DepositKind::Message { msg_id })
            .and_then(|p| p.acked_seq);
        self.store_message(MessageRecord {
            id,
            conversation,
            author: Author::Me,
            content: StoredContent::Text {
                body: content.body,
                format: content.format,
                reply_to: content.reply_to,
                thread_root: content.thread_root,
                mentions: content.mentions,
                everyone: content.everyone,
            },
            sent_at_ms: now,
            seq: status_now.map(Seq),
            status: if status_now.is_some() {
                MessageStatus::Acked
            } else {
                MessageStatus::Pending
            },
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: self.sending_expiry(conversation, now),
            extras: crate::model::RecordExtras { flags, ..crate::model::RecordExtras::default() },
        })?;
        self.dirty = true;
        self.self_update_if_due(&group_id).await;
        Ok(id)
    }

    /// Commits our self update in a conversation when the rhythm asks for
    /// one (see [`GroupMeta::self_update_due`]). A failure is kept in
    /// diagnostics and retried with backoff by the next send or
    /// maintenance; until our commit is merged the update stays due.
    ///
    /// [`GroupMeta::self_update_due`]: super::state::GroupMeta::self_update_due
    pub(super) async fn self_update_if_due(&mut self, group_id: &[u8]) {
        let now = self.now();
        let Some(meta) = self.state.groups.iter().find(|g| g.group_id == group_id) else {
            return;
        };
        // A commit overtaking the messages held back would end the epoch
        // they are read in.
        if !meta.self_update_due(now) || self.is_blocked(&meta.contact_id) || self.may_write_to(&meta.contact_id).is_err() {
            return;
        }
        if self.key_update_retry.get(group_id).is_some_and(|(_, at)| *at > now) {
            return;
        }
        let contact_id = meta.contact_id.clone();
        match Box::pin(self.self_update(&contact_id)).await {
            Ok(()) => {
                self.key_update_retry.remove(group_id);
            }
            Err(e) => {
                let failures = self.key_update_retry.get(group_id).map_or(0, |(f, _)| *f) + 1;
                let at = now.saturating_add(super::maintenance::backoff(failures));
                self.key_update_retry.insert(group_id.to_vec(), (failures, at));
                self.last_error = Some(format!("self update deferred: {e}"));
            }
        }
    }

    /// Commits a self update (post-compromise security) for a conversation.
    /// The commit travels as an object; it takes effect when the feed
    /// orders its pointer. Nothing happens while one of ours is pending.
    pub async fn self_update(&mut self, contact_id: &str) -> Result<()> {
        Box::pin(self.commit_own_leaf(contact_id, OwnCommit::SelfUpdate)).await.map(drop)
    }

    /// Rotates our contact key in a conversation: a new persona takes our
    /// leaf through a commit signed by the current one, which the peer
    /// checks. It takes effect when the feed orders the commit; key
    /// transparency then logs the new key as the next generation, and the
    /// safety number changes on both sides. A commit of the peer ordered
    /// first cancels it (`KtCounts::rotations_lost`): call again.
    pub async fn rotate_contact_key(&mut self, contact_id: &str) -> Result<()> {
        Box::pin(self.commit_own_leaf(contact_id, OwnCommit::Rotate)).await.map(drop)
    }

    /// Commits a change of our side of a conversation; returns the Welcome
    /// of a device added.
    pub(super) async fn commit_own_leaf(&mut self, contact_id: &str, what: OwnCommit) -> Result<Option<Vec<u8>>> {
        let group_id = self
            .state
            .contacts
            .iter()
            .find(|c| c.id == contact_id)
            .map(|c| c.group_id.clone())
            .ok_or(CoreError::NotFound)?;
        let mut group = Group::load(&self.provider, &group_id)?;
        if group.has_pending_commit() {
            return match what {
                OwnCommit::SelfUpdate => Ok(None),
                OwnCommit::Rotate | OwnCommit::AddDevice(_) | OwnCommit::RemoveDevice(_) | OwnCommit::Recertify | OwnCommit::Restore(..) => {
                    Err(CoreError::State("a commit is pending"))
                }
            };
        }
        // Out at once whatever the user answers: a revoked device and the
        // leaves the contact lost.
        self.make_way_for_commit(contact_id, matches!(what, OwnCommit::RemoveDevice(_) | OwnCommit::Restore(..)))?;
        let (commit, welcome) = match what {
            OwnCommit::Rotate if self.leaves.contains_key(contact_id) => {
                return Err(CoreError::State("only the device holding the contact key rotates it"));
            }
            OwnCommit::Rotate => {
                self.persona_for_rotation(contact_id)?;
                let made = group.rotate(&self.provider, self.signer_for(contact_id)?, self.next_persona(contact_id)?);
                if made.is_err() {
                    self.drop_next_persona(contact_id);
                }
                (made?, None)
            }
            OwnCommit::SelfUpdate => (group.self_update(&self.provider, self.leaf_signer_for(contact_id)?)?, None),
            OwnCommit::Recertify => (group.recertify(&self.provider, self.leaf_signer_for(contact_id)?)?, None),
            OwnCommit::AddDevice(kp) => {
                let (commit, welcome) = group.add(&self.provider, self.leaf_signer_for(contact_id)?, *kp)?;
                (commit, Some(welcome))
            }
            OwnCommit::RemoveDevice(key_hash) => {
                let at = group
                    .leaves()
                    .into_iter()
                    .find(|&l| group.leaf_signature_key(l).is_some_and(|k| kdf::ct_eq(&kdf::sha256(&[&k]), &key_hash)))
                    .ok_or(CoreError::NotFound)?;
                (group.remove(&self.provider, self.leaf_signer_for(contact_id)?, &[at])?, None)
            }
            OwnCommit::Restore(kp, lost) => {
                let (commit, welcome) = group.replace(&self.provider, self.leaf_signer_for(contact_id)?, &lost, *kp)?;
                (commit, Some(welcome))
            }
        };
        let sealed = seal_object(&commit)?;
        if let Err(e) = self.object_put(&sealed, OBJECT_TTL_HOURS, COMMIT_MAX_READS).await {
            group.clear_pending(&self.provider)?;
            self.drop_next_persona(contact_id);
            return Err(e);
        }
        let pointer = proto::encode(&ref_to_msg(&sealed.reference));
        if let Err(e) = self
            .send_app(contact_id, ContentType::HandshakeObject, pointer, Some(commit))
            .await
        {
            let mut group = Group::load(&self.provider, &group_id)?;
            group.clear_pending(&self.provider)?;
            self.drop_next_persona(contact_id);
            return Err(e);
        }
        self.dirty = true;
        Ok(welcome)
    }
}

/// What a commit of our side of a conversation does.
pub(super) enum OwnCommit {
    SelfUpdate,
    Rotate,
    /// Adds a device of our household, certified for this conversation.
    AddDevice(Box<openmls::prelude::KeyPackage>),
    /// Removes a revoked device of our household (the `SHA-256` of its
    /// leaf signature key).
    RemoveDevice([u8; 32]),
    /// Our leaf takes the certificate it now holds (same key).
    Recertify,
    /// The contact's side restored from the words: its lost leaves out,
    /// the restored device in.
    Restore(Box<openmls::prelude::KeyPackage>, Vec<u32>),
}

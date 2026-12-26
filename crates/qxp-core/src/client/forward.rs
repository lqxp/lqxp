//! Forwarding: a message of one conversation sent again, as ours,
//! to other conversations under the mark "Forwarded".
//!
//! A forward is a new message: a new id, our clock, our signature. It
//! carries the text as shown now (the last edit) with its format, or the
//! file with its description, and the mark. It never carries the author
//! or the id of the original, its conversation, what it answered, its
//! thread, its mentions, its reactions, its edits or its receipts, and
//! there is no count of how often something was forwarded.
//!
//! A file is sealed again under a fresh file key and uploaded again for
//! each target: two conversations never read the same object, so
//! the server cannot link them by it. The core holds no plaintext of a
//! file (the cache blobs live in the platform's vault), so the platform
//! hands the bytes over: every piece of the `ready` part, opened with
//! [`Client::open_media_piece`] and concatenated. They are checked against
//! the source's manifest before anything is prepared.
//!
//! Everything is checked before anything is sent: one source or target
//! that is refused refuses the whole call.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::state::{DepositKind, MessageStatus};
use super::Client;
use super::media::MAX_THUMBNAIL_LEN;
use crate::attachment::{classify, links_of, parse_voice, showable_preview, MediaInfo};
use crate::content;
use crate::model::{
    AppContent, Author, ContentType, ConversationId, FileKind, MediaMeta, MessageFlags, MessageId, MessageRecord, NotSent,
    OutgoingAttachment, RecordExtras, RenderPolicy, Seq, StoredContent, Text,
};
use crate::message_id::NewMessage;
use crate::{CoreError, Result};

/// Messages forwarded by one call.
pub const MAX_FORWARD_MESSAGES: usize = 16;
/// Conversations one call forwards to.
pub const MAX_FORWARD_TARGETS: usize = 8;

/// A message to forward, with the bytes of its file when it is one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardSource {
    /// A message kept on this device, of a conversation we are still in.
    pub message: MessageId,
    /// For a file (required): its whole plaintext, read from the media
    /// cache. Absent for a text.
    pub data: Option<Vec<u8>>,
    /// The plaintext of the file's preview, to forward it too. Without it
    /// a file that had a preview is forwarded without one.
    pub thumbnail: Option<Vec<u8>>,
}

/// What [`Client::forward_message`] needs for a message, see
/// [`Client::forward_info`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ForwardInfo {
    /// The message is a file: its bytes are required.
    pub file: bool,
    /// The file has a preview, whose bytes may be given too.
    pub thumbnail: bool,
}

/// One message a forward made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ForwardedMessage {
    /// The message that was forwarded.
    pub source: MessageId,
    /// Where the new message is.
    pub conversation: ConversationId,
    /// The new message, ours: a text is deposited already, a file is
    /// `uploading` until [`Client::transfer_step`] has put its chunks.
    pub message: MessageId,
}

/// What of a message travels in a forward.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Payload {
    Text(Text),
    File { attachment: OutgoingAttachment, meta: MediaMeta, has_thumbnail: bool },
}

const FORWARDED: MessageFlags = MessageFlags { silent: false, forwarded: true, view_once: false };

/// What a forward of `record` carries: its words or its file, the mark,
/// and nothing that names where it came from.
///
/// # Errors
/// `NotFound` for a message whose time is over, `Invalid` for anything
/// that is not a text or a file (deleted, a poll, a timer line, content
/// this client cannot read) and for a view-once file.
fn payload_of(record: &MessageRecord, now: u64) -> Result<Payload> {
    if record.expires_at_ms.is_some_and(|t| t <= now) {
        return Err(CoreError::NotFound);
    }
    if record.extras.flags.view_once {
        return Err(CoreError::Invalid);
    }
    match &record.content {
        StoredContent::Text { format, .. } => Ok(Payload::Text(Text {
            body: record.text().unwrap_or_default().to_owned(),
            format: *format,
            reply_to: None,
            thread_root: None,
            mentions: Vec::new(),
            everyone: false,
            flags: FORWARDED,
        })),
        StoredContent::Attachment { full, thumbnail } => {
            let manifest = full.manifest()?;
            let kind = manifest.kind();
            if kind == FileKind::Avatar {
                return Err(CoreError::Invalid);
            }
            let attachment = OutgoingAttachment {
                kind,
                mime: manifest.claimed_mime().as_str().to_owned(),
                name: manifest.name().and_then(|n| n.shown()),
                waveform: manifest.media().filter(|_| kind == FileKind::Voice).map(|m| m.waveform().to_vec()),
            };
            // The album names another message of the source conversation.
            let meta = MediaMeta { alt_text: record.extras.meta.alt_text.clone(), album: None };
            Ok(Payload::File { attachment, meta, has_thumbnail: thumbnail.is_some() })
        }
        StoredContent::Unsupported { .. }
        | StoredContent::ExpiryChange { .. }
        | StoredContent::Poll { .. }
        | StoredContent::Deleted
        | StoredContent::Feature { .. }
        | StoredContent::BadgeGift { .. } => Err(CoreError::Invalid),
    }
}

/// The rule of [`Client::send_attachment`] for a preview, checked here
/// before anything is sent: a peer's manifest may break it.
pub(super) fn sendable_preview(kind: FileKind, preview: &[u8]) -> Result<()> {
    if preview.len() > MAX_THUMBNAIL_LEN {
        return Err(CoreError::TooLarge);
    }
    let previewable = matches!(kind, FileKind::Image | FileKind::Video);
    if !previewable || !showable_preview(preview) {
        return Err(CoreError::Invalid);
    }
    Ok(())
}

/// A checked source: what travels, and the file's bytes.
struct Checked {
    source: MessageId,
    payload: Payload,
    data: Option<Zeroizing<Vec<u8>>>,
    thumbnail: Option<Zeroizing<Vec<u8>>>,
}

impl Client {
    /// Whether we are still in `conversation`: a contact, or a group this
    /// device was not removed from.
    fn in_conversation(&self, conversation: ConversationId) -> bool {
        let id = conversation.to_text();
        self.state.contacts.iter().any(|c| c.id == id) || self.held(conversation).is_ok_and(|g| !g.device.is_removed())
    }

    /// The record of a message that may be forwarded, and what travels.
    fn forward_payload(&self, message: MessageId) -> Result<(&MessageRecord, Payload)> {
        let record = self.messages.find_any(&message).ok_or(CoreError::NotFound)?;
        if !self.in_conversation(record.conversation) {
            return Err(CoreError::NotFound);
        }
        Ok((record, payload_of(record, self.now())?))
    }

    /// Whether `message` can be forwarded, and what the call needs: the
    /// bytes of a file and, if wanted, of its preview. Call it to show or
    /// hide "Forward" and before reading the media cache.
    ///
    /// # Errors
    /// `NotFound` for a message this device does not have, whose time is
    /// over, or of a conversation we are no longer in; `Invalid` for a
    /// message that is not a text or a file (deleted, a poll, a timer
    /// line, content of a newer client) and for a view-once file.
    pub fn forward_info(&self, message: MessageId) -> Result<ForwardInfo> {
        Ok(match self.forward_payload(message)?.1 {
            Payload::Text(_) => ForwardInfo { file: false, thumbnail: false },
            Payload::File { has_thumbnail, .. } => ForwardInfo { file: true, thumbnail: has_thumbnail },
        })
    }

    /// Checks one source and its bytes.
    fn check_source(&self, source: ForwardSource) -> Result<Checked> {
        let ForwardSource { message, data, thumbnail } = source;
        let (record, payload) = self.forward_payload(message)?;
        let (data, thumbnail) = match (&record.content, &payload, data, thumbnail) {
            (_, Payload::Text(_), None, None) => (None, None),
            (StoredContent::Attachment { full, thumbnail: stored }, Payload::File { attachment, .. }, Some(data), thumbnail) => {
                // The bytes are the source's, not another file's: a forward
                // sends what the user saw.
                links_of(&full.manifest()?, &data)?;
                if attachment.kind != FileKind::File && classify(attachment.kind, &data).policy == RenderPolicy::Refused {
                    return Err(CoreError::Invalid);
                }
                match (stored, &thumbnail) {
                    (Some(stored), Some(t)) => {
                        links_of(&stored.manifest()?, t)?;
                        sendable_preview(attachment.kind, t)?;
                    }
                    (None, Some(_)) => return Err(CoreError::Invalid),
                    (_, None) => {}
                }
                if attachment.kind == FileKind::Voice {
                    let waveform = attachment.waveform.clone().ok_or(CoreError::Invalid)?;
                    MediaInfo::new(FileKind::Voice, parse_voice(&data)?.duration_ms(), waveform)?;
                }
                (Some(Zeroizing::new(data)), thumbnail.map(Zeroizing::new))
            }
            _ => return Err(CoreError::Invalid),
        };
        Ok(Checked { source: message, payload, data, thumbnail })
    }

    /// Checks that we may write `posts` messages to `target` now.
    fn check_target(&self, target: ConversationId, posts: usize) -> Result<()> {
        if self.held(target).is_ok() {
            return self.check_group_posts(target, posts);
        }
        let id = target.to_text();
        if self.state.contacts.iter().all(|c| c.id != id) {
            return Err(CoreError::NotFound);
        }
        if self.is_blocked(&id) {
            return Err(CoreError::Blocked);
        }
        self.may_write_to(&id)
    }

    /// Forwards one message to 1 to [`MAX_FORWARD_TARGETS`] conversations:
    /// [`Client::forward_messages`] for a single source.
    ///
    /// # Errors
    /// Those of [`Client::forward_messages`].
    pub async fn forward_message(&mut self, source: ForwardSource, targets: &[ConversationId]) -> Result<Vec<ForwardedMessage>> {
        Box::pin(self.forward_messages(vec![source], targets)).await
    }

    /// Forwards 1 to [`MAX_FORWARD_MESSAGES`] messages, in the order
    /// given, to 1 to [`MAX_FORWARD_TARGETS`] distinct conversations (a
    /// source's own conversation may be one). Each target receives each
    /// message as a new message of ours marked "Forwarded"; nothing names
    /// the original, its author or its conversation. Returns the new
    /// messages, source by source and, for each, target by target.
    ///
    /// Texts go to one-to-one conversations and to groups, and are
    /// deposited like any text. Files go to both too: each copy is sealed
    /// under its own new key and shown at once as `uploading`; call [`Client::transfer_step`] until it returns
    /// false to upload it, as after [`Client::send_attachment`].
    ///
    /// A file marked [`NotSent::Message`] sent to its own conversation is
    /// not a forward but the same message tried again: without the mark,
    /// and in place of the first one. The same for
    /// [`NotSent::MaybeMessage`], where the contact may then have it twice.
    ///
    /// Everything is checked first: when the call fails for one of the
    /// reasons below, nothing was sent anywhere. A failure after that (the
    /// server refuses a deposit, a group's slow mode) ends the call with
    /// its error; the messages made before it stay sent.
    ///
    /// # Errors
    /// * `Invalid`: no source or no target, a target given twice, a source
    ///   that is not a text or a file (deleted, a poll, a timer line,
    ///   content of a newer client) or is a view-once file, a file without
    ///   its bytes, bytes with a text, a preview for a file that has none.
    /// * `TooLarge`: more sources or targets than allowed, or more file
    ///   copies than uploads may run at once
    ///   ([`super::media::MAX_UPLOADS`], those in progress included).
    /// * `NotFound`: a source this device does not have, whose time is
    ///   over, or of a conversation we are no longer in; a target that is
    ///   not a conversation of ours, or a group we were removed from.
    /// * `AuthFailed`: bytes that are not the source file's (or its
    ///   preview's).
    /// * `Blocked`: a target contact is blocked.
    /// * `Conflict`: we are muted in a target group, or it is locked or in
    ///   slow mode (for more than one message, files still uploading
    ///   included) and we hold no role there.
    pub async fn forward_messages(&mut self, sources: Vec<ForwardSource>, targets: &[ConversationId]) -> Result<Vec<ForwardedMessage>> {
        if sources.is_empty() || targets.is_empty() {
            return Err(CoreError::Invalid);
        }
        if sources.len() > MAX_FORWARD_MESSAGES || targets.len() > MAX_FORWARD_TARGETS {
            return Err(CoreError::TooLarge);
        }
        if targets.iter().enumerate().any(|(i, t)| targets[..i].contains(t)) {
            return Err(CoreError::Invalid);
        }
        let checked = sources.into_iter().map(|s| self.check_source(s)).collect::<Result<Vec<Checked>>>()?;
        let files = checked.iter().filter(|c| c.data.is_some()).count();
        for target in targets {
            self.check_target(*target, checked.len())?;
        }
        if self.media().uploads.len() + files * targets.len() > super::media::MAX_UPLOADS {
            return Err(CoreError::TooLarge);
        }
        let mut made = Vec::with_capacity(checked.len() * targets.len());
        for Checked { source, payload, data, thumbnail } in checked {
            for &conversation in targets {
                let message = match (&payload, &data) {
                    (Payload::Text(text), _) if self.is_group(conversation) => Box::pin(self.forward_text_to_group(conversation, text.clone())).await?,
                    (Payload::Text(text), _) => Box::pin(self.forward_text(conversation, text.clone())).await?,
                    (Payload::File { attachment, meta, .. }, Some(data)) => {
                        // the bytes are copied once per target
                        // (each upload owns its source); share them behind
                        // an `Arc` if forwards of large files to many
                        // conversations run short of memory.
                        let again = matches!(self.not_sent(&source), Some(NotSent::Message | NotSent::MaybeMessage)).then(|| self.messages.find(conversation, &source)).flatten().map(|r| r.extras.clone());
                        let retried = again.is_some();
                        let extras = again.unwrap_or_else(|| RecordExtras { flags: FORWARDED, meta: meta.clone(), ..RecordExtras::default() });
                        let thumbnail = thumbnail.as_ref().map(|t| t.to_vec());
                        let sent = self.send_attachment_marked(conversation, attachment.clone(), data.to_vec(), thumbnail, extras)?;
                        if retried {
                            self.delete_local(conversation, &[source])?;
                        }
                        sent
                    }
                    (Payload::File { .. }, None) => return Err(CoreError::Invalid),
                };
                made.push(ForwardedMessage { source, conversation, message });
            }
        }
        Ok(made)
    }

    /// Our own record of a forwarded text.
    fn forwarded_record(&self, id: MessageId, conversation: ConversationId, text: &Text, now: u64, expires_at_ms: Option<u64>) -> MessageRecord {
        MessageRecord {
            id,
            conversation,
            author: Author::Me,
            content: StoredContent::Text {
                body: text.body.clone(),
                format: text.format,
                reply_to: None,
                thread_root: None,
                mentions: Vec::new(),
                everyone: false,
            },
            sent_at_ms: now,
            seq: None,
            status: MessageStatus::Pending,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms,
            extras: RecordExtras { flags: text.flags, ..RecordExtras::default() },
        }
    }

    /// A forwarded text to a contact, as [`Client::send_reply`] sends one.
    async fn forward_text(&mut self, conversation: ConversationId, text: Text) -> Result<MessageId> {
        let contact_id = conversation.to_text();
        let group_id = self.state.contacts.iter().find(|c| c.id == contact_id).map(|c| c.group_id.clone()).ok_or(CoreError::NotFound)?;
        let new = self.new_message(conversation)?;
        let (id, msg_id) = (new.id, *new.id.as_bytes());
        let now = self.now();
        let (schema, body) = (content::text_schema(&text), content::text_body(&text));
        self.send_app_schema(&contact_id, ContentType::Text, schema, body, None, new).await?;
        let acked = self.state.pending.iter().find(|p| p.kind == DepositKind::Message { msg_id }).and_then(|p| p.acked_seq);
        let mut record = self.forwarded_record(id, conversation, &text, now, self.sending_expiry(conversation, now));
        if let Some(seq) = acked {
            (record.seq, record.status) = (Some(Seq(seq)), MessageStatus::Acked);
        }
        self.store_message(record)?;
        self.self_update_if_due(&group_id).await;
        Ok(id)
    }

    /// A forwarded text to a group, as [`Client::send`] sends one there.
    async fn forward_text_to_group(&mut self, conversation: ConversationId, text: Text) -> Result<MessageId> {
        let now = self.now();
        let i = self.held_index(conversation)?;
        let NewMessage { sent, id } = self.new_message(conversation)?;
        let record = self.forwarded_record(id, conversation, &text, now, self.group_expiry(i, now, now));
        let (seal, mls, token) = self.seal_in_group(conversation, &AppContent::Text(text), true, sent).await?;
        self.store_message(record)?;
        let kind = DepositKind::GroupMessage { msg_id: *id.as_bytes() };
        Box::pin(self.queue_deposit(seal, mls, kind, token, now)).await?;
        Ok(id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::attachment::{AttachmentTtl, ClaimedMime, ExpiryHour, ReplicaCount, Upload};
    use crate::model::{AlbumRef, ContactKeyId, EditRecord, Emoji, MemberRef, ReactionRecord, StoredPart, TextFormat};

    const NOW: u64 = 1_800_000_000_000;

    fn record(content: StoredContent) -> MessageRecord {
        MessageRecord {
            id: MessageId::from_bytes([0xa1; 16]),
            conversation: ConversationId::from_bytes([0xc2; 16]),
            author: Author::Peer { leaf: 0x0e0e_0e0e, contact_key: ContactKeyId::from_bytes([0xb3; 32]) },
            content,
            sent_at_ms: NOW - 5_000,
            seq: Some(Seq(77)),
            status: MessageStatus::Received,
            committed_at_ms: Some(NOW - 4_000),
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: RecordExtras::default(),
        }
    }

    fn rich_text() -> MessageRecord {
        let member = MemberRef(ContactKeyId::from_bytes([0xd4; 32]));
        let mut r = record(StoredContent::Text {
            body: "first words".into(),
            format: TextFormat::Markdown,
            reply_to: Some(MessageId::from_bytes([0xe5; 16])),
            thread_root: Some(MessageId::from_bytes([0xf6; 16])),
            mentions: vec![member],
            everyone: true,
        });
        r.edits.push(EditRecord { id: MessageId::from_bytes([0x17; 16]), body: "last words".into(), sent_at_ms: NOW - 1_000, seq: Some(Seq(78)), committed_at_ms: None });
        r.reactions.push(ReactionRecord { author: r.author, emoji: Emoji::parse("👍").unwrap() });
        r.extras.flags.silent = true;
        r.extras.saved = true;
        r.extras.pinned = true;
        r
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn a_forwarded_text_is_the_last_words_and_the_mark_alone() {
        let source = rich_text();
        let Payload::Text(text) = payload_of(&source, NOW).unwrap() else { panic!() };
        assert_eq!(
            text,
            Text { body: "last words".into(), format: TextFormat::Markdown, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: FORWARDED }
        );
        // On the wire: the words and the mark; no id, no key, no leaf, no
        // conversation, no time of the original.
        let new_id = MessageId::from_bytes([0x29; 16]);
        let (t, schema, body) = content::encode_content(&AppContent::Text(text.clone()), new_id).unwrap();
        assert_eq!((t, schema), (ContentType::Text, content::TEXT_SCHEMA_FLAGS));
        assert_eq!(body, content::text_body(&text));
        let app = crate::proto::encode(&content::app_message(t, schema, body, &new_id, NOW, None, None));
        for (what, secret) in [
            ("source id", &[0xa1u8; 16][..]),
            ("source conversation", &[0xc2; 16]),
            ("author key", &[0xb3; 32]),
            ("author leaf", &0x0e0e_0e0e_u32.to_be_bytes()),
            ("author leaf", &0x0e0e_0e0e_u32.to_le_bytes()),
            ("mentioned member", &[0xd4; 32]),
            ("answered message", &[0xe5; 16]),
            ("thread", &[0xf6; 16]),
            ("edit id", &[0x17; 16]),
            ("first text", b"first words"),
            ("reaction", "👍".as_bytes()),
            ("source time", &(NOW - 5_000).to_be_bytes()),
            ("source time", &(NOW - 5_000).to_le_bytes()),
        ] {
            assert!(!contains(&app, secret), "the forward carries the {what}");
        }
        assert!(contains(&app, b"last words"));
        // Exactly the message a fresh text with the mark would be.
        let fresh = Text { body: "last words".into(), format: TextFormat::Markdown, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: FORWARDED };
        assert_eq!(app, crate::proto::encode(&content::app_message(t, schema, content::text_body(&fresh), &new_id, NOW, None, None)));
    }

    fn file(kind: FileKind, name: Option<&str>) -> (MessageRecord, Vec<u8>) {
        let data = vec![7u8; 300];
        let expiry = ExpiryHour::after(NOW, AttachmentTtl::DEFAULT).unwrap();
        let name = name.map(|n| crate::attachment::FileName::parse(n).unwrap());
        let upload = Upload::prepare(&data, kind, ClaimedMime::parse("application/pdf").unwrap(), name, &[1], ReplicaCount::new(4).unwrap(), expiry).unwrap();
        let part = StoredPart { manifest: upload.manifest().encode().to_vec(), replica: Some(0) };
        (record(StoredContent::Attachment { full: part.clone(), thumbnail: Some(part) }), data)
    }

    #[test]
    fn a_forwarded_file_keeps_its_description_and_leaves_its_album() {
        let (mut source, _) = file(FileKind::File, Some("report.pdf"));
        source.extras.meta = MediaMeta { alt_text: Some("a chart".into()), album: Some(AlbumRef { first: MessageId::from_bytes([0x3a; 16]), index: 1, count: 2 }) };
        source.extras.flags.silent = true;
        let Payload::File { attachment, meta, has_thumbnail } = payload_of(&source, NOW).unwrap() else { panic!() };
        assert_eq!(attachment, OutgoingAttachment { kind: FileKind::File, mime: "application/pdf".into(), name: Some("report.pdf".into()), waveform: None });
        assert_eq!(meta, MediaMeta { alt_text: Some("a chart".into()), album: None });
        assert!(has_thumbnail);
    }

    #[test]
    fn what_is_gone_once_or_unreadable_is_not_forwarded() {
        let text = || record(StoredContent::Text { body: "hi".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false });
        assert!(payload_of(&text(), NOW).is_ok());
        // Expired, to the millisecond.
        let mut expiring = text();
        expiring.expires_at_ms = Some(NOW + 1);
        assert!(payload_of(&expiring, NOW).is_ok());
        assert_eq!(payload_of(&expiring, NOW + 1).unwrap_err(), CoreError::NotFound);
        // View once: a file, or a text a modified peer marked so.
        let (mut once, _) = file(FileKind::Image, None);
        assert!(payload_of(&once, NOW).is_ok());
        once.extras.flags.view_once = true;
        assert_eq!(payload_of(&once, NOW).unwrap_err(), CoreError::Invalid);
        let mut once_text = text();
        once_text.extras.flags.view_once = true;
        assert_eq!(payload_of(&once_text, NOW).unwrap_err(), CoreError::Invalid);
        let (avatar, _) = file(FileKind::Avatar, None);
        assert_eq!(payload_of(&avatar, NOW).unwrap_err(), CoreError::Invalid);
        let broken = StoredPart { manifest: vec![1, 2, 3], replica: Some(0) };
        assert_eq!(payload_of(&record(StoredContent::Attachment { full: broken, thumbnail: None }), NOW).unwrap_err(), CoreError::StateCorrupted);
        let poll = crate::model::PollCreate { question: "q".into(), options: vec!["a".into(), "b".into()], multi: false, closes_at_day: None };
        for content in [
            StoredContent::Deleted,
            StoredContent::Unsupported { content_type: 99, schema: 1 },
            StoredContent::ExpiryChange { timer: crate::model::ExpiryTimer::Day1 },
            StoredContent::Poll { poll, votes: Vec::new(), closed_at: None },
            StoredContent::Feature { content_type: 20, schema: 1, body: vec![1] },
        ] {
            assert_eq!(payload_of(&record(content.clone()), NOW).unwrap_err(), CoreError::Invalid, "{content:?}");
        }
    }

    /// A forward of a forward is marked once: there is no counter.
    #[test]
    fn a_forward_of_a_forward_looks_like_any_forward() {
        let mut again = rich_text();
        again.extras.flags.forwarded = true;
        assert_eq!(payload_of(&again, NOW).unwrap(), payload_of(&rich_text(), NOW).unwrap());
    }
}

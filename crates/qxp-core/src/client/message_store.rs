//! Messages, kept out of the state blob: pages of at most
//! [`PAGE_RECORDS`] records per conversation, each persisted on its own so
//! that a new message rewrites one page, not the whole history.
//!
//! Blob: `"QXPM" ‖ u16 version ‖ postcard(Vec<MessagePage>)`. Version 7
//! records carry their extras (sender marks, media metadata, saved,
//! pinned) and may be feature content or Markdown; version 6
//! records may be tombstones of messages deleted for everyone; version 5
//! texts keep their mentions and records may be group polls; version 4
//! records may be attachments; version 3 records carry their expiry time
//! and may be timer change lines; version 2 (edits, reactions and the checkpoint time, no expiry) and
//! version 1 (none of these) are still read. The vault
//! keeps one blob per page ([`Client::export_message_pages`]); a native
//! client may keep all pages in one blob ([`Client::export_message_store`]).
//! Both load through [`Client::import_message_store`].

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::state::{MessageStatus, MAX_MESSAGES_PER_CONTACT};
use super::Client;
use crate::content::{Rejected, EDIT_WINDOW_MS, MAX_EDITS, MAX_REACTION_EMOJI};
use crate::group::MAX_CLOCK_LEAD_MS;
use crate::mls::PairSide;
use crate::model::{GIFT_LIFETIME_MS, MAX_GIFT_ITEMS};
use crate::model::{
    Author, ContactKeyId, ConversationId, EditRecord, Emoji, MediaMeta, MessageFlags, MessageId, MessagePageBlob, MessageRecord, MessageView,
    OutgoingContent, Reaction, ReactionRecord, ReadableMessage, Seq, StoreRepairs, StoredContent,
};
use crate::search::SearchIndex;
use crate::{kdf, CoreError, Result};

pub const STORE_MAGIC: &[u8; 4] = b"QXPM";
/// Version of the message store blobs this client writes and reads.
pub const STORE_VERSION: u16 = 1;
/// Records per page.
pub const PAGE_RECORDS: usize = 200;

/// A page: up to [`PAGE_RECORDS`] consecutive records of one conversation,
/// oldest first. Page indices grow with time; the oldest page goes first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagePage {
    pub conversation: ConversationId,
    pub index: u32,
    pub records: Vec<MessageRecord>,
}

/// A [`MessagePage`] borrowed from the store, encoded alike.
#[derive(Serialize)]
struct PageRef<'a> {
    conversation: ConversationId,
    index: u32,
    records: &'a [MessageRecord],
}

/// Encodes pages as one message store blob.
pub fn encode_pages<P: Serialize>(pages: &[P]) -> Result<Vec<u8>> {
    let body = postcard::to_allocvec(pages).map_err(|_| CoreError::Serialization)?;
    let mut out = Vec::with_capacity(6 + body.len());
    out.extend_from_slice(STORE_MAGIC);
    out.extend_from_slice(&STORE_VERSION.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Postcard of exactly `body`.
fn exactly<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
    let (value, trailing): (T, &[u8]) = postcard::take_from_bytes(body).map_err(|_| CoreError::Serialization)?;
    if !trailing.is_empty() {
        return Err(CoreError::Serialization);
    }
    Ok(value)
}

/// Decodes a message store blob, whole or not at all: magic, a known
/// version, postcard consumed exactly, each page of 1 to [`PAGE_RECORDS`]
/// records of its own conversation with distinct ids, no page twice, and
/// in each record what [`MessageStore`] itself would accept.
///
/// What this client writes always passes. The loader mends what earlier
/// versions wrote instead ([`Client::import_message_store`]).
pub fn decode_pages(bytes: &[u8]) -> Result<Vec<MessagePage>> {
    let pages = read_pages(bytes)?;
    for page in &pages {
        let mut ids = BTreeSet::new();
        if page.records.iter().any(|r| r.conversation != page.conversation || !ids.insert(r.id) || !well_formed(r)) {
            return Err(CoreError::Serialization);
        }
    }
    Ok(pages)
}

/// The pages of a blob, their records not checked yet. No bound on its
/// length: the vault authenticated it, and a page is as long as what was
/// received.
fn read_pages(bytes: &[u8]) -> Result<Vec<MessagePage>> {
    let rest = bytes.strip_prefix(STORE_MAGIC).ok_or(CoreError::Serialization)?;
    let (version, body) = rest.split_at_checked(2).ok_or(CoreError::Serialization)?;
    let version = u16::from_be_bytes([version[0], version[1]]);
    if version != STORE_VERSION {
        return Err(CoreError::State("unsupported message store format"));
    }
    let pages: Vec<MessagePage> = exactly(body)?;
    let mut keys = BTreeSet::new();
    for page in &pages {
        if page.records.is_empty() || page.records.len() > PAGE_RECORDS || !keys.insert((page.conversation, page.index))
        {
            return Err(CoreError::Serialization);
        }
    }
    Ok(pages)
}

/// The texts of one opened page, oldest first, without the account they
/// belong to; none from a page that does not decode. Left out: what has
/// disappeared by `now_ms`, and what may be seen once only.
#[must_use]
pub fn readable_messages(bytes: &[u8], now_ms: u64) -> Vec<ReadableMessage> {
    let records = read_pages(bytes).unwrap_or_default().into_iter().flat_map(|p| p.records);
    records
        .filter(|r| r.expires_at_ms.is_none_or(|t| t > now_ms) && !r.extras.flags.view_once)
        .filter_map(|r| {
            let r = mended(r)?;
            let text = r.text()?.to_owned();
            Some(ReadableMessage { conversation: r.conversation, from_me: r.from_me(), sent_at_ms: r.sent_at_ms, text })
        })
        .collect()
}

/// Last date a record keeps: the end of the year 9999. Beyond it a client
/// cannot write the date, and past 2^53 the web client cannot even read it.
pub(crate) const MAX_DATE_MS: u64 = 253_402_300_799_999;

/// The date of a received item as its sender gives it, unless it is more
/// than [`MAX_CLOCK_LEAD_MS`] past the checkpoint that proves the item (the
/// lead group messages are allowed): the checkpoint's then.
pub(super) const fn received_date(sent_at_ms: u64, checkpoint_ms: u64) -> u64 {
    if sent_at_ms > checkpoint_ms.saturating_add(MAX_CLOCK_LEAD_MS) {
        checkpoint_ms
    } else {
        sent_at_ms
    }
}

/// Takes from a record what [`well_formed`] refuses and can go without its
/// message: `None` when the message itself cannot be kept.
pub(crate) fn mended(mut r: MessageRecord) -> Option<MessageRecord> {
    match r.content {
        StoredContent::Deleted => r.erase(),
        StoredContent::ExpiryChange { .. } => r.expires_at_ms = None,
        _ => {}
    }
    if !matches!(r.content, StoredContent::Attachment { .. }) {
        r.extras.meta = MediaMeta::default();
    }
    for (date, committed) in std::iter::once((&mut r.sent_at_ms, r.committed_at_ms)).chain(r.edits.iter_mut().map(|e| (&mut e.sent_at_ms, e.committed_at_ms))) {
        if *date > MAX_DATE_MS {
            *date = committed.unwrap_or(MAX_DATE_MS).min(MAX_DATE_MS);
        }
    }
    if !matches!(r.content, StoredContent::Text { .. }) {
        r.edits.clear();
    }
    let mut ids = BTreeSet::from([r.id]);
    r.edits.retain(|e| ids.insert(e.id) && valid_text(&e.body));
    r.edits.truncate(MAX_EDITS);
    let (mut pairs, mut distinct) = (BTreeSet::new(), BTreeSet::new());
    r.reactions.retain(|x| {
        (distinct.contains(&x.emoji) || distinct.len() < MAX_REACTION_EMOJI)
            && pairs.insert((x.author, x.emoji.clone()))
            && {
                distinct.insert(x.emoji.clone());
                true
            }
    });
    well_formed(&r).then_some(r)
}

/// Edits only on a text, within their bound and with distinct ids;
/// reactions once per (author, emoji), within the distinct emoji bound;
/// no expiry on a timer line; no date past [`MAX_DATE_MS`].
fn well_formed(r: &MessageRecord) -> bool {
    if r.sent_at_ms > MAX_DATE_MS || r.edits.iter().any(|e| e.sent_at_ms > MAX_DATE_MS) {
        return false;
    }
    if matches!(r.content, StoredContent::ExpiryChange { .. }) && r.expires_at_ms.is_some() {
        return false;
    }
    // Feature content is kept only as a body that decodes; media metadata
    // only on a file.
    if let StoredContent::Feature { content_type, schema, body } = &r.content {
        if crate::content::decode_stored(*content_type, *schema, body, r.id).is_none() {
            return false;
        }
    }
    if !r.extras.meta.is_empty() && !matches!(r.content, StoredContent::Attachment { .. }) {
        return false;
    }
    if matches!(&r.content, StoredContent::BadgeGift { items } if items.is_empty() || items.len() > MAX_GIFT_ITEMS) {
        return false;
    }
    let mut edit_ids = BTreeSet::new();
    let edits_ok = r.edits.is_empty()
        || (matches!(r.content, StoredContent::Text { .. })
            && r.edits.len() <= MAX_EDITS
            && r.edits.iter().all(|e| e.id != r.id && edit_ids.insert(e.id) && valid_text(&e.body)));
    if matches!(r.content, StoredContent::Deleted) && !r.reactions.is_empty() {
        return false;
    }
    let mut pairs = BTreeSet::new();
    if !edits_ok || !r.reactions.iter().all(|x| pairs.insert((x.author, &x.emoji))) {
        return false;
    }
    let distinct: BTreeSet<&Emoji> = r.reactions.iter().map(|x| &x.emoji).collect();
    distinct.len() <= MAX_REACTION_EMOJI
}

fn gift_end(r: &MessageRecord) -> Option<u64> {
    let StoredContent::BadgeGift { items } = &r.content else { return None };
    items.iter().any(|(_, code)| code.is_some()).then(|| r.sent_at_ms.saturating_add(GIFT_LIFETIME_MS))
}

fn valid_text(body: &str) -> bool {
    !body.is_empty() && body.len() <= crate::content::MAX_TEXT_BYTES
}

type PageKey = (ConversationId, u32);

/// The pages in memory, and those changed since the last export.
#[derive(Default)]
pub(crate) struct MessageStore {
    pages: BTreeMap<PageKey, Vec<MessageRecord>>,
    /// Changed pages; a key without a page is a page to delete.
    dirty: BTreeSet<PageKey>,
    /// Pages the vault holds and this client could not read: left there
    /// (a newer version may read them), their place never written.
    unreadable: BTreeSet<PageKey>,
    /// What loading the pages took.
    repairs: StoreRepairs,
    /// Expiry time of the records that have one, soonest first. An entry
    /// whose record has gone or changed its time is skipped.
    expiries: BTreeSet<(u64, ConversationId, MessageId)>,
    /// When the codes of each badge gift still holding some are erased.
    gift_ends: BTreeSet<(u64, ConversationId, MessageId)>,
    /// Search terms of the texts in `pages`, changed with them.
    pub(crate) index: SearchIndex,
}

/// Where a record sorts in search results: our clock for our messages,
/// the checkpoint time for a contact's (its own clock is not trusted to
/// order anything), its clock only for records stored without one.
fn search_time(r: &MessageRecord) -> u64 {
    if r.from_me() {
        return r.sent_at_ms;
    }
    r.committed_at_ms.unwrap_or(r.sent_at_ms)
}

fn index_record(index: &mut SearchIndex, r: &MessageRecord) {
    index.set((r.conversation, r.id), r.text(), search_time(r));
}

impl MessageStore {
    fn keys_of(&self, conversation: ConversationId) -> impl DoubleEndedIterator<Item = &PageKey> {
        self.pages.range((conversation, 0)..=(conversation, u32::MAX)).map(|(k, _)| k)
    }

    fn count(&self, conversation: ConversationId) -> usize {
        self.pages.range((conversation, 0)..=(conversation, u32::MAX)).map(|(_, r)| r.len()).sum()
    }

    /// Appends a record to its conversation, dropping the oldest beyond
    /// [`MAX_MESSAGES_PER_CONTACT`]. `Invalid` for one the loader would
    /// refuse: malformed, or under the id of a message already there.
    pub(crate) fn push(&mut self, record: MessageRecord) -> Result<()> {
        let conversation = record.conversation;
        if !well_formed(&record) || self.find(conversation, &record.id).is_some() {
            return Err(CoreError::Invalid);
        }
        if let Some(at) = record.expires_at_ms {
            self.expiries.insert((at, conversation, record.id));
        }
        index_record(&mut self.index, &record);
        if let Some(at) = gift_end(&record) {
            self.gift_ends.insert((at, conversation, record.id));
        }
        let unread = self.unreadable.range((conversation, 0)..=(conversation, u32::MAX)).next_back();
        let key = match self.keys_of(conversation).next_back().max(unread).copied() {
            Some(last) if self.pages.get(&last).is_some_and(|r| r.len() < PAGE_RECORDS) => last,
            Some((_, index)) => (conversation, index.checked_add(1).ok_or(CoreError::TooLarge)?),
            None => (conversation, 0),
        };
        self.pages.entry(key).or_default().push(record);
        self.dirty.insert(key);
        self.trim(conversation);
        Ok(())
    }

    /// Whether pages of a conversation could not be read.
    pub(super) fn has_unreadable(&self, conversation: ConversationId) -> bool {
        self.unreadable.range((conversation, 0)..=(conversation, u32::MAX)).next().is_some()
    }

    /// Drops the oldest records beyond [`MAX_MESSAGES_PER_CONTACT`];
    /// returns how many.
    fn trim(&mut self, conversation: ConversationId) -> u32 {
        let mut dropped = 0;
        for _ in MAX_MESSAGES_PER_CONTACT..self.count(conversation) {
            let Some(first) = self.keys_of(conversation).next().copied() else { break };
            if let Some(records) = self.pages.get_mut(&first) {
                let oldest = records.remove(0);
                self.index.remove(&(oldest.conversation, oldest.id));
                if records.is_empty() {
                    self.pages.remove(&first);
                }
            }
            self.dirty.insert(first);
            dropped += 1;
        }
        dropped
    }

    /// Records of a conversation, oldest first.
    pub(crate) fn conversation(&self, conversation: ConversationId) -> impl DoubleEndedIterator<Item = &MessageRecord> {
        self.pages.range((conversation, 0)..=(conversation, u32::MAX)).flat_map(|(_, r)| r.iter())
    }

    /// The record of message `id` in a conversation.
    pub(crate) fn find(&self, conversation: ConversationId, id: &MessageId) -> Option<&MessageRecord> {
        self.conversation(conversation).find(|r| r.id == *id)
    }

    /// The record of one of our messages.
    pub(crate) fn own(&self, id: &MessageId) -> Option<&MessageRecord> {
        self.pages.values().find_map(|records| records.iter().find(|r| r.id == *id && r.from_me()))
    }

    /// Sets when message `id` of a conversation disappears.
    pub(crate) fn set_expiry(&mut self, conversation: ConversationId, id: &MessageId, expires_at_ms: Option<u64>) {
        let Some(at) = self.locate(conversation, id) else {
            return;
        };
        let Some(record) = self.at_mut(at) else {
            return;
        };
        if record.expires_at_ms == expires_at_ms {
            return;
        }
        record.expires_at_ms = expires_at_ms;
        if let Some(t) = expires_at_ms {
            self.expiries.insert((t, conversation, *id));
        }
        self.dirty.insert(at.0);
    }

    /// When the next record expires or the next gift's codes end.
    pub(crate) fn next_expiry(&self) -> Option<u64> {
        [self.expiries.first(), self.gift_ends.first()].into_iter().flatten().map(|(t, _, _)| *t).min()
    }

    /// Erases the codes of the gifts whose 14 days are over (`at_ms`
    /// included). Whether a record changed.
    pub(crate) fn purge_gift_codes(&mut self, at_ms: u64) -> bool {
        let mut changed = false;
        while let Some(&(t, conversation, id)) = self.gift_ends.first() {
            if t > at_ms {
                break;
            }
            self.gift_ends.pop_first();
            changed |= self.erase_gift_codes(conversation, &id);
        }
        changed
    }

    /// Erases the codes of one gift; its page is written again. Whether it
    /// held any.
    pub(crate) fn erase_gift_codes(&mut self, conversation: ConversationId, id: &MessageId) -> bool {
        let Some(at) = self.locate(conversation, id) else { return false };
        let erased = self.at_mut(at).is_some_and(MessageRecord::erase_gift_codes);
        if erased {
            self.dirty.insert(at.0);
        }
        erased
    }

    /// Erases the records whose time has come (`at_ms` included), with
    /// their edits and reactions; their pages are rewritten, or deleted
    /// when emptied. Returns them, soonest first.
    pub(crate) fn purge_expired(&mut self, at_ms: u64) -> Vec<(ConversationId, MessageId)> {
        let mut gone = Vec::new();
        while let Some(&(t, conversation, id)) = self.expiries.first() {
            if t > at_ms {
                break;
            }
            self.expiries.pop_first();
            let Some((key, i)) = self.locate(conversation, &id) else {
                continue;
            };
            let Some(records) = self.pages.get_mut(&key) else {
                continue;
            };
            if records.get(i).and_then(|r| r.expires_at_ms) != Some(t) {
                continue;
            }
            records.remove(i);
            if records.is_empty() {
                self.pages.remove(&key);
            }
            self.index.remove(&(conversation, id));
            self.dirty.insert(key);
            gone.push((conversation, id));
        }
        gone
    }

    /// The record of a message, in any conversation.
    pub(crate) fn find_any(&self, id: &MessageId) -> Option<&MessageRecord> {
        self.pages.values().find_map(|records| records.iter().find(|r| r.id == *id))
    }

    /// Every starred record, in store order (`client::saved`).
    pub(crate) fn saved(&self) -> impl Iterator<Item = &MessageRecord> {
        self.pages.values().flat_map(|records| records.iter()).filter(|r| r.extras.saved)
    }

    /// The record of one of our messages, marked changed.
    pub(crate) fn own_mut(&mut self, id: &MessageId) -> Option<&mut MessageRecord> {
        let (key, record) = self
            .pages
            .iter_mut()
            .find_map(|(k, records)| records.iter_mut().find(|r| r.id == *id && r.from_me()).map(|r| (*k, r)))?;
        self.dirty.insert(key);
        Some(record)
    }

    /// Page and position of message `id` in a conversation.
    fn locate(&self, conversation: ConversationId, id: &MessageId) -> Option<(PageKey, usize)> {
        self.pages
            .range((conversation, 0)..=(conversation, u32::MAX))
            .find_map(|(k, records)| records.iter().position(|r| r.id == *id).map(|i| (*k, i)))
    }

    fn at_mut(&mut self, (key, i): (PageKey, usize)) -> Option<&mut MessageRecord> {
        self.pages.get_mut(&key)?.get_mut(i)
    }

    /// Adds `edit` by `author` to message `target`, ordered at `at_ms`:
    /// the checkpoint time of a received edit, our clock for one we send.
    /// `Ok(false)`: this edit is already there.
    pub(crate) fn apply_edit(
        &mut self,
        conversation: ConversationId,
        author: Author,
        target: &MessageId,
        edit: EditRecord,
        at_ms: u64,
    ) -> core::result::Result<bool, Rejected> {
        let at = self.locate(conversation, target).ok_or(Rejected::UnknownTarget)?;
        let record = self.pages.get_mut(&at.0).and_then(|r| r.get_mut(at.1)).ok_or(Rejected::UnknownTarget)?;
        if record.edits.iter().any(|e| e.id == edit.id) {
            return Ok(false);
        }
        if let Some(why) = edit_refusal(record, author, at_ms) {
            return Err(why);
        }
        if edit.id == record.id || !valid_text(&edit.body) {
            return Err(Rejected::Body);
        }
        // Feed order; ours (no position yet) follow, in the order sent,
        // which is the order the feed gives them.
        let pos = match edit.seq {
            Some(seq) => record.edits.iter().position(|e| e.seq.is_none_or(|s| s > seq)).unwrap_or(record.edits.len()),
            None => record.edits.len(),
        };
        record.edits.insert(pos, edit);
        index_record(&mut self.index, record);
        self.dirty.insert(at.0);
        Ok(true)
    }

    /// Takes back our edit `id` of message `target`: nobody else has it.
    pub(crate) fn take_back_edit(&mut self, conversation: ConversationId, target: &MessageId, id: &MessageId) {
        let Some(at) = self.locate(conversation, target) else { return };
        let Some(record) = self.pages.get_mut(&at.0).and_then(|r| r.get_mut(at.1)) else { return };
        record.edits.retain(|e| e.id != *id);
        index_record(&mut self.index, record);
        self.dirty.insert(at.0);
    }

    /// Deletes message `target` for everyone at `at_ms` (checkpoint time
    /// of a received delete, our clock for ours): its content, edits and
    /// reactions give way to a tombstone and it leaves the search index.
    /// `Ok(false)`: already deleted.
    pub(crate) fn delete(
        &mut self,
        conversation: ConversationId,
        author: Author,
        target: &MessageId,
        at_ms: u64,
    ) -> core::result::Result<bool, Rejected> {
        let at = self.locate(conversation, target).ok_or(Rejected::UnknownTarget)?;
        let record = self.at_mut(at).ok_or(Rejected::UnknownTarget)?;
        if record.content == StoredContent::Deleted {
            return Ok(false);
        }
        if let Some(why) = delete_refusal(record, author, at_ms) {
            return Err(why);
        }
        record.erase();
        self.index.remove(&(conversation, *target));
        self.dirty.insert(at.0);
        Ok(true)
    }

    /// Adds or removes the reaction of `author`. `Ok(false)`: nothing to
    /// change (added twice, or removed when absent). A deleted message
    /// takes none.
    pub(crate) fn apply_reaction(
        &mut self,
        conversation: ConversationId,
        author: Author,
        reaction: &Reaction,
    ) -> core::result::Result<bool, Rejected> {
        let at = self.locate(conversation, &reaction.target).ok_or(Rejected::UnknownTarget)?;
        let record = self.at_mut(at).ok_or(Rejected::UnknownTarget)?;
        if record.content == StoredContent::Deleted {
            return Err(Rejected::NotEditable);
        }
        let existing = record.reactions.iter().position(|r| r.author == author && r.emoji == reaction.emoji);
        match (reaction.add, existing) {
            (true, Some(_)) | (false, None) => return Ok(false),
            (false, Some(pos)) => {
                record.reactions.remove(pos);
            }
            (true, None) => {
                if new_emoji_over_limit(record, &reaction.emoji) {
                    return Err(Rejected::TooManyReactions);
                }
                record.reactions.push(ReactionRecord { author, emoji: reaction.emoji.clone() });
            }
        }
        self.dirty.insert(at.0);
        Ok(true)
    }

    /// Our edit `id` was seen in the verified feed at `seq`, under a
    /// checkpoint of time `at_ms`. The rule receivers apply is applied
    /// again with that time: an edit ordered past the window is taken
    /// back here as it is refused there. Returns the conversation and the
    /// edited message when it was one of our edits.
    pub(crate) fn own_edit_committed(
        &mut self,
        id: &MessageId,
        seq: Seq,
        at_ms: u64,
    ) -> Option<(ConversationId, MessageId, core::result::Result<(), Rejected>)> {
        let (key, record) = self.pages.iter_mut().find_map(|(k, records)| {
            records.iter_mut().find(|r| r.from_me() && r.edits.iter().any(|e| e.id == *id)).map(|r| (*k, r))
        })?;
        self.dirty.insert(key);
        let late = record.committed_at_ms.is_some_and(|start| at_ms.saturating_sub(start) > EDIT_WINDOW_MS);
        if late {
            record.edits.retain(|e| e.id != *id);
            index_record(&mut self.index, record);
            return Some((record.conversation, record.id, Err(Rejected::EditWindowClosed)));
        }
        if let Some(edit) = record.edits.iter_mut().find(|e| e.id == *id) {
            edit.seq = Some(seq);
            edit.committed_at_ms = Some(at_ms);
        }
        Some((record.conversation, record.id, Ok(())))
    }

    /// A record of a conversation, marked changed.
    pub(crate) fn get_mut(&mut self, conversation: ConversationId, id: &MessageId) -> Option<&mut MessageRecord> {
        let (key, record) = self
            .pages
            .range_mut((conversation, 0)..=(conversation, u32::MAX))
            .find_map(|(k, records)| records.iter_mut().find(|r| r.id == *id).map(|r| (*k, r)))?;
        self.dirty.insert(key);
        Some(record)
    }

    /// Removes the messages `ids` of a conversation (a moderator deleted
    /// them for everyone).
    pub(crate) fn remove_messages(&mut self, conversation: ConversationId, ids: &[MessageId]) {
        for id in ids {
            self.index.remove(&(conversation, *id));
        }
        let keys: Vec<PageKey> = self.keys_of(conversation).copied().collect();
        for key in keys {
            let Some(records) = self.pages.get_mut(&key) else { continue };
            let before = records.len();
            records.retain(|r| !ids.contains(&r.id));
            if records.len() != before {
                if records.is_empty() {
                    self.pages.remove(&key);
                }
                self.dirty.insert(key);
            }
        }
    }

    pub(crate) fn remove_conversation(&mut self, conversation: ConversationId) {
        self.clear_pages(conversation);
        let unread: Vec<PageKey> = self.unreadable.range((conversation, 0)..=(conversation, u32::MAX)).copied().collect();
        for key in unread {
            self.unreadable.remove(&key);
            self.dirty.insert(key);
        }
    }

    /// Takes a conversation's readable pages out, to write them again.
    pub(crate) fn clear_pages(&mut self, conversation: ConversationId) {
        let keys: Vec<PageKey> = self.keys_of(conversation).copied().collect();
        for key in keys {
            self.pages.remove(&key);
            self.dirty.insert(key);
        }
        self.index.remove_conversation(conversation);
    }

    /// Adds a decoded page, mended: what earlier versions let in goes from
    /// its records, a record beyond repair goes alone, and of two messages
    /// under one id the earlier in the conversation stays, in whatever
    /// order the pages come. A save cut between two pages may leave more
    /// messages than the bound: the oldest go. What goes and was not a
    /// second copy of a message kept counts as lost. A page already loaded
    /// is a conflict.
    fn insert(&mut self, page: MessagePage) -> Result<()> {
        let conversation = page.conversation;
        let key = (conversation, page.index);
        if self.pages.contains_key(&key) {
            return Err(CoreError::State("message page loaded twice"));
        }
        let mut held: BTreeMap<MessageId, PageKey> =
            self.pages.range((conversation, 0)..=(conversation, u32::MAX)).flat_map(|(k, records)| records.iter().map(|r| (r.id, *k))).collect();
        let mut records = Vec::with_capacity(page.records.len());
        for r in page.records {
            let sound = well_formed(&r);
            let Some(r) = mended(r).filter(|r| r.conversation == conversation) else {
                // Not a reason to write the page again: a newer version may
                // still read it there.
                self.repairs.lost_messages += 1;
                continue;
            };
            let twin = held.get(&r.id).copied();
            if !sound || twin.is_some() {
                let kept = twin.and_then(|t| self.pages.get(&t).unwrap_or(&records).iter().find(|k| k.id == r.id));
                if kept.is_some_and(|k| !same_message(k, &r)) {
                    self.repairs.lost_messages += 1;
                } else {
                    self.repairs.repaired += 1;
                }
                self.dirty.insert(key);
            }
            match twin {
                Some(other) if other <= key => continue,
                Some(other) => {
                    if let Some(later) = self.pages.get_mut(&other) {
                        later.retain(|t| t.id != r.id);
                        if later.is_empty() {
                            self.pages.remove(&other);
                        }
                    }
                    self.dirty.insert(other);
                }
                None => {}
            }
            if let Some(at) = r.expires_at_ms {
                self.expiries.insert((at, conversation, r.id));
            }
            index_record(&mut self.index, &r);
            if let Some(at) = gift_end(&r) {
                self.gift_ends.insert((at, conversation, r.id));
            }
            held.insert(r.id, key);
            records.push(r);
        }
        if !records.is_empty() {
            self.pages.insert(key, records);
        } else if !self.dirty.contains(&key) {
            self.unreadable.insert(key);
        }
        self.repairs.lost_messages += self.trim(conversation);
        Ok(())
    }

    /// The page as encoded before [`PageRef`]: a copy of its records.
    #[cfg(test)]
    fn owned_page(&self, key: PageKey) -> Option<MessagePage> {
        self.pages.get(&key).map(|records| MessagePage { conversation: key.0, index: key.1, records: records.clone() })
    }

    fn page(&self, key: PageKey) -> Option<PageRef<'_>> {
        self.pages.get(&key).map(|records| PageRef { conversation: key.0, index: key.1, records })
    }
}

/// Whether two records under one id are copies of one message (one of them
/// deleted since, perhaps), not two messages.
fn same_message(a: &MessageRecord, b: &MessageRecord) -> bool {
    a.author == b.author && (a.content == b.content || [a, b].iter().any(|r| r.content == StoredContent::Deleted))
}

/// Why `author` may not edit `record` at `at_ms`, if it may not: only
/// the author edits, only a text, within [`EDIT_WINDOW_MS`] of the
/// target's checkpoint (of its sending time for one of ours not yet in
/// the feed; a received message stored without a checkpoint time is too
/// old to tell), at most [`MAX_EDITS`] times.
pub(crate) fn edit_refusal(record: &MessageRecord, author: Author, at_ms: u64) -> Option<Rejected> {
    if record.author != author {
        return Some(Rejected::NotAuthor);
    }
    if !matches!(record.content, StoredContent::Text { .. }) {
        return Some(Rejected::NotEditable);
    }
    if window_closed(record, at_ms) {
        return Some(Rejected::EditWindowClosed);
    }
    if record.edits.len() >= MAX_EDITS {
        return Some(Rejected::TooManyEdits);
    }
    None
}

/// Whether [`EDIT_WINDOW_MS`] from the target's checkpoint (from its
/// sending time for one of ours not yet in the feed; a received message
/// stored without a checkpoint time is too old to tell) has passed.
pub(crate) fn window_closed(record: &MessageRecord, at_ms: u64) -> bool {
    let start = record.committed_at_ms.or_else(|| record.from_me().then_some(record.sent_at_ms));
    start.is_none_or(|start| at_ms.saturating_sub(start) > EDIT_WINDOW_MS)
}

/// Why `author` may not delete `record` for everyone at `at_ms`: only the
/// author, only a message (not a timer line), within the edit window.
pub(crate) fn delete_refusal(record: &MessageRecord, author: Author, at_ms: u64) -> Option<Rejected> {
    if record.author != author {
        return Some(Rejected::NotAuthor);
    }
    if matches!(record.content, StoredContent::ExpiryChange { .. }) {
        return Some(Rejected::NotEditable);
    }
    if window_closed(record, at_ms) {
        return Some(Rejected::EditWindowClosed);
    }
    None
}

/// Whether adding `emoji` to `record` passes [`MAX_REACTION_EMOJI`]
/// distinct emoji.
pub(crate) fn new_emoji_over_limit(record: &MessageRecord, emoji: &Emoji) -> bool {
    if record.reactions.iter().any(|r| r.emoji == *emoji) {
        return false;
    }
    record.reactions.iter().map(|r| &r.emoji).collect::<BTreeSet<_>>().len() >= MAX_REACTION_EMOJI
}

/// A peer's author in a one-to-one conversation whose leaf MLS gave.
fn peer(leaf: u32, contact_key_public: &[u8; 32]) -> Author {
    Author::Peer { leaf, contact_key: ContactKeyId::from_bytes(kdf::sha256(&[contact_key_public.as_slice()])) }
}

impl Client {
    pub(super) fn conversation_of(contact_id: &str) -> Result<ConversationId> {
        ConversationId::from_text(contact_id)
    }

    /// The author of a message of the conversation with `contact_id` that
    /// MLS gave from `leaf` with this `side`
    /// ([`crate::mls::Incoming::Application`]): the contact, or us from
    /// another of our devices. `UntrustedKey` for a device of neither side,
    /// or removed since.
    pub(super) fn author_of(&self, contact_id: &str, side: Option<PairSide>, leaf: u32) -> Result<Author> {
        let contact = self.state.contacts.iter().find(|c| c.id == contact_id).ok_or(CoreError::NotFound)?;
        match side {
            Some(PairSide::Peer) => Ok(peer(leaf, &contact.peer_ik)),
            Some(PairSide::Own) => Ok(Author::Me),
            None => Err(CoreError::UntrustedKey),
        }
    }

    pub(super) fn store_message(&mut self, record: MessageRecord) -> Result<()> {
        self.messages.push(record)?;
        self.dirty = true;
        Ok(())
    }

    pub(super) fn set_message_status(&mut self, id: &MessageId, status: MessageStatus, seq: Option<u64>) {
        let Some(m) = self.messages.own_mut(id) else {
            return;
        };
        // Never downgrade (an acknowledgement arriving after inclusion).
        if m.status == MessageStatus::Included && status == MessageStatus::Acked {
            return;
        }
        m.status = status.clone();
        if let Some(seq) = seq {
            m.seq = Some(Seq(seq));
        } else if status == MessageStatus::Pending {
            // To be sent again: the place of the refused copy is nothing.
            m.seq = None;
        }
        self.push_event(super::ClientEvent::MessageStatus { message_id: id.to_text(), status });
        self.dirty = true;
    }

    /// Refuses a badge gift: its codes are erased and nothing is sent.
    pub fn refuse_badge_gift(&mut self, conversation: ConversationId, message: MessageId) -> Result<()> {
        let record = self.messages.find(conversation, &message).ok_or(CoreError::NotFound)?;
        if !matches!(record.content, StoredContent::BadgeGift { .. }) {
            return Err(CoreError::Invalid);
        }
        if self.messages.erase_gift_codes(conversation, &message) {
            self.dirty = true;
        }
        Ok(())
    }

    /// Messages of a conversation, oldest first.
    #[must_use]
    pub fn messages(&self, contact_id: &str) -> Vec<MessageRecord> {
        match Self::conversation_of(contact_id) {
            Ok(conversation) => self.messages.conversation(conversation).cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// At most `limit` (1 to [`PAGE_RECORDS`]) messages of a conversation
    /// older than `before` (the newest when `None`), oldest first.
    pub fn message_page(
        &self,
        conversation: ConversationId,
        before: Option<MessageId>,
        limit: usize,
    ) -> Result<Vec<MessageRecord>> {
        if limit == 0 || limit > PAGE_RECORDS {
            return Err(CoreError::Invalid);
        }
        if !self.state.contacts.iter().any(|c| Self::conversation_of(&c.id).ok() == Some(conversation)) && !self.is_group(conversation) {
            return Err(CoreError::NotFound);
        }
        let mut newest_first = self.messages.conversation(conversation).rev();
        if let Some(before) = before {
            if !newest_first.by_ref().any(|r| r.id == before) {
                return Err(CoreError::NotFound);
            }
        }
        let mut page: Vec<MessageRecord> = newest_first.take(limit).cloned().collect();
        page.reverse();
        Ok(page)
    }

    /// Sends content in a conversation; returns its message id.
    pub async fn send(&mut self, conversation: ConversationId, content: OutgoingContent) -> Result<MessageId> {
        self.send_marked(conversation, content, MessageFlags::default()).await
    }

    /// As [`Self::send`], a text carrying the sender's `flags`.
    pub(super) async fn send_marked(&mut self, conversation: ConversationId, content: OutgoingContent, flags: MessageFlags) -> Result<MessageId> {
        if self.is_group(conversation) && matches!(content, OutgoingContent::Text { .. } | OutgoingContent::ExpiryChange { .. }) {
            return Box::pin(self.send_group(conversation, content, flags)).await;
        }
        let contact_id = conversation.to_text();
        match content {
            OutgoingContent::Text { body, format, reply_to, mentions, everyone } => {
                if !mentions.is_empty() || everyone {
                    return Err(CoreError::Invalid);
                }
                Box::pin(self.send_formatted(&contact_id, &body, format, reply_to, flags)).await
            }
            OutgoingContent::Edit { target, body } => Box::pin(self.edit_message(conversation, target, &body)).await,
            OutgoingContent::Reaction { target, emoji, add } => {
                Box::pin(self.react(conversation, Reaction { target, emoji, add })).await
            }
            OutgoingContent::ExpiryChange { timer } => Box::pin(self.set_expiry_timer(conversation, timer)).await,
            OutgoingContent::Delete { targets } => Box::pin(self.delete_for_everyone(conversation, &targets)).await,
        }
    }

    /// The thread a reply to `target` joins, when this conversation has
    /// `target`.
    pub(super) fn thread_of(&self, conversation: ConversationId, target: &MessageId) -> Option<MessageId> {
        self.messages.find(conversation, target).map(MessageRecord::thread)
    }

    /// Views of records, each reply with the quote of the message it
    /// answers, looked up in the reply's own conversation only.
    #[must_use]
    pub fn message_views(&self, records: &[MessageRecord]) -> Vec<MessageView> {
        let conversations: BTreeSet<ConversationId> = records.iter().map(|r| r.conversation).collect();
        let mut counts: BTreeMap<ConversationId, BTreeMap<MessageId, u32>> = BTreeMap::new();
        for conversation in conversations {
            let roots = counts.entry(conversation).or_default();
            for reply in self.messages.conversation(conversation).filter(|r| r.reply_to().is_some()) {
                let count = roots.entry(reply.thread()).or_default();
                *count = count.saturating_add(1);
            }
        }
        records
            .iter()
            .map(|r| {
                let mut view = MessageView::new(r, r.reply_to().and_then(|id| self.messages.find(r.conversation, &id)));
                view.thread_replies = counts.get(&r.conversation).and_then(|c| c.get(&r.id)).copied().unwrap_or(0);
                (view.status, view.seen_by) = self.receipt_state(r);
                view.not_sent = self.state.ext.not_sent.iter().find(|n| (n.conversation, n.message) == (r.conversation, r.id)).map(|n| n.what.view());
                view
            })
            .collect()
    }

    /// A thread, oldest first: its first message, when still kept, and
    /// every reply in it. `NotFound` for an unknown conversation.
    pub fn thread(&self, conversation: ConversationId, root: MessageId) -> Result<Vec<MessageRecord>> {
        if !self.state.contacts.iter().any(|c| Self::conversation_of(&c.id).ok() == Some(conversation)) && !self.is_group(conversation) {
            return Err(CoreError::NotFound);
        }
        Ok(self.messages.conversation(conversation).filter(|r| r.thread() == root).cloned().collect())
    }

    /// The pages changed since the last export, each as its own blob (a
    /// page without bytes is to be deleted).
    pub fn export_message_pages(&mut self) -> Result<Vec<MessagePageBlob>> {
        let keys: Vec<PageKey> = self.messages.dirty.iter().copied().collect();
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let bytes = match self.messages.page(key) {
                Some(page) => Some(encode_pages(std::slice::from_ref(&page))?),
                None => None,
            };
            out.push(MessagePageBlob { conversation: key.0, index: key.1, bytes });
        }
        self.messages.dirty.clear();
        // Every page that opens is loaded by now: a delete still waiting for
        // one of a conversation without unreadable pages waits for nothing.
        let (messages, waiting) = (&self.messages, &mut self.state.ext.late_deletes);
        waiting.retain(|d| messages.has_unreadable(d.conversation));
        Ok(out)
    }

    /// Every page in one blob.
    pub fn export_message_store(&mut self) -> Result<Vec<u8>> {
        let pages: Vec<PageRef<'_>> = self.messages.pages.keys().filter_map(|k| self.messages.page(*k)).collect();
        let blob = encode_pages(&pages)?;
        self.messages.dirty.clear();
        Ok(blob)
    }

    /// Whether the state still has this conversation.
    fn keeps_messages_of(&self, conversation: ConversationId) -> bool {
        self.is_group(conversation) || self.state.contacts.iter().any(|c| Self::conversation_of(&c.id).ok() == Some(conversation))
    }

    /// Loads one page as the vault keeps it: `None` when the vault could
    /// not open it (damaged, or of a newer version). A page that cannot be
    /// read costs its own messages only, and its place in the vault is
    /// left as it is ([`Self::store_repairs`] counts it).
    pub fn import_message_page(&mut self, conversation: ConversationId, index: u32, bytes: Option<&[u8]>) -> Result<()> {
        if self.messages.pages.contains_key(&(conversation, index)) {
            return Err(CoreError::State("message page loaded twice"));
        }
        if bytes.is_some_and(|b| self.import_message_store(b).is_ok()) {
            return Ok(());
        }
        if self.keeps_messages_of(conversation) {
            self.messages.unreadable.insert((conversation, index));
            self.messages.repairs.unreadable_pages += 1;
        } else {
            self.messages.dirty.insert((conversation, index));
        }
        Ok(())
    }

    /// What loading the message pages repaired and lost.
    #[must_use]
    pub fn store_repairs(&self) -> StoreRepairs {
        self.messages.repairs
    }

    /// Loads a message store blob (one page or many) exported earlier: a
    /// blob that does not decode is refused whole, a record earlier
    /// versions damaged is mended ([`Self::store_repairs`]). The caller
    /// authenticated the blob first. Pages of a conversation removed since
    /// are marked for deletion.
    pub fn import_message_store(&mut self, bytes: &[u8]) -> Result<()> {
        let pages = read_pages(bytes)?;
        let loaded: BTreeSet<ConversationId> = pages.iter().map(|p| p.conversation).collect();
        for page in pages {
            if self.keeps_messages_of(page.conversation) {
                self.messages.insert(page)?;
            } else {
                self.messages.dirty.insert((page.conversation, page.index));
            }
        }
        self.apply_late_deletes(&loaded);
        // A device that was off while messages ran out erases them before
        // anything shows them.
        self.purge_expired();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::model::{MemberRef, RecordExtras, TextFormat};

    fn record(conversation: u8, n: u16) -> MessageRecord {
        let mut id = [conversation; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        MessageRecord {
            id: MessageId::from_bytes(id),
            conversation: ConversationId::from_bytes([conversation; 16]),
            author: if n.is_multiple_of(2) { Author::Me } else { peer(1, &[conversation; 32]) },
            content: StoredContent::Text {
                body: format!("m{n}"),
                format: TextFormat::Plain,
                reply_to: None,
                thread_root: None,
                mentions: if n.is_multiple_of(3) { vec![MemberRef(ContactKeyId::from_bytes([conversation; 32]))] } else { Vec::new() },
                everyone: n.is_multiple_of(5),
            },
            sent_at_ms: u64::from(n),
            seq: Some(Seq(u64::from(n))),
            status: MessageStatus::Received,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: RecordExtras::default(),
        }
    }

    #[test]
    fn pages_fill_rotate_and_mark_changes() {
        let mut store = MessageStore::default();
        let conv = ConversationId::from_bytes([1; 16]);
        for n in 0..1_000 {
            store.push(record(1, n)).unwrap();
        }
        assert_eq!(store.keys_of(conv).count(), 5);
        assert_eq!(store.dirty.len(), 5);
        store.dirty.clear();
        store.push(record(1, 1_000)).unwrap();
        // Page 5 opened; the oldest record left page 0.
        assert_eq!(store.dirty.iter().map(|k| k.1).collect::<Vec<_>>(), [0, 5]);
        assert_eq!(store.count(conv), MAX_MESSAGES_PER_CONTACT);
        assert_eq!(store.conversation(conv).next().unwrap().text(), Some("m1"));
        store.dirty.clear();
        for n in 1_001..1_200 {
            store.push(record(1, n)).unwrap();
        }
        assert!(!store.pages.contains_key(&(conv, 0)), "an emptied page is deleted");
        assert!(store.dirty.contains(&(conv, 0)));
        assert_eq!(store.conversation(conv).next().unwrap().text(), Some("m200"));
        store.dirty.clear();
        let id = store.conversation(conv).rfind(|r| r.from_me()).unwrap().id;
        assert!(store.own_mut(&id).is_some());
        assert_eq!(store.dirty.iter().copied().collect::<Vec<_>>(), [(conv, 5)]);
    }

    #[test]
    fn blobs_round_trip_and_hostile_ones_are_refused() {
        let page = |c: u8, index: u32, n: std::ops::Range<u16>| MessagePage {
            conversation: ConversationId::from_bytes([c; 16]),
            index,
            records: n.map(|i| record(c, i)).collect(),
        };
        let pages = vec![page(1, 0, 0..200), page(1, 1, 200..201), page(2, 7, 0..3)];
        let blob = encode_pages(&pages).unwrap();
        assert_eq!(&blob[..6], b"QXPM\x00\x01");
        assert_eq!(decode_pages(&blob).unwrap(), pages);
        assert_eq!(decode_pages(&encode_pages::<MessagePage>(&[]).unwrap()).unwrap(), []);

        let mut foreign = page(1, 0, 0..2);
        foreign.records[1].conversation = ConversationId::from_bytes([2; 16]);
        let mut twice = page(1, 0, 0..2);
        twice.records[1].id = twice.records[0].id;
        for bad in [
            vec![page(1, 0, 0..201)],
            vec![page(1, 0, 0..0)],
            vec![page(1, 0, 0..1), page(1, 0, 1..2)],
            vec![foreign],
            vec![twice],
        ] {
            assert!(decode_pages(&encode_pages(&bad).unwrap()).is_err(), "{bad:?}");
        }
        let mut future = blob.clone();
        future[5] = 8;
        assert!(matches!(decode_pages(&future), Err(CoreError::State(_))));
        for cut in [0, 3, 4, 5, 6, blob.len() - 1] {
            assert!(decode_pages(&blob[..cut]).is_err(), "cut at {cut}");
        }
        assert!(decode_pages(&[blob.as_slice(), &[0]].concat()).is_err(), "trailing byte");
        let mut wrong_magic = blob.clone();
        wrong_magic[0] = b'X';
        assert!(decode_pages(&wrong_magic).is_err());
    }

    const CONV: ConversationId = ConversationId::from_bytes([1; 16]);
    const T0: u64 = 1_761_264_000_000;

    fn peer_of(n: u8) -> Author {
        peer(1, &[n; 32])
    }

    fn emoji(n: usize) -> Emoji {
        Emoji::parse(Emoji::listed()[n]).unwrap()
    }

    /// A store with message 0 (ours, committed at `T0`), message 1 (the
    /// peer's, committed at `T0`), and message 2 (the peer's, of a type
    /// this client cannot read).
    fn store() -> MessageStore {
        let mut store = MessageStore::default();
        for n in 0..3 {
            let mut r = record(1, n);
            r.committed_at_ms = Some(T0);
            r.author = if n == 0 { Author::Me } else { peer_of(1) };
            if n == 2 {
                r.content = StoredContent::Unsupported { content_type: 99, schema: 1 };
            }
            store.push(r).unwrap();
        }
        store.dirty.clear();
        store
    }

    fn id(n: u16) -> MessageId {
        record(1, n).id
    }

    fn edit(n: u8, seq: Option<u64>) -> EditRecord {
        EditRecord {
            id: MessageId::from_bytes([0xe0 | n; 16]),
            body: format!("edit {n}"),
            sent_at_ms: T0,
            seq: seq.map(Seq),
            committed_at_ms: seq.map(|_| T0),
        }
    }

    #[test]
    fn edits_apply_in_feed_order_once() {
        let mut store = store();
        assert_eq!(store.apply_edit(CONV, peer_of(1), &id(1), edit(3, Some(30)), T0), Ok(true));
        assert_eq!(store.dirty.len(), 1);
        assert_eq!(store.apply_edit(CONV, peer_of(1), &id(1), edit(2, Some(20)), T0 + 1), Ok(true));
        assert_eq!(store.apply_edit(CONV, peer_of(1), &id(1), edit(3, Some(30)), T0 + 2), Ok(false), "replayed edit");
        let target = store.find(CONV, &id(1)).unwrap();
        assert_eq!(target.edits.iter().map(|e| e.body.as_str()).collect::<Vec<_>>(), ["edit 2", "edit 3"]);
        assert_eq!(target.text(), Some("edit 3"), "the last in feed order shows");
        // Ours, before the feed has them, follow in the order sent.
        assert_eq!(store.apply_edit(CONV, Author::Me, &id(0), edit(5, None), T0), Ok(true));
        assert_eq!(store.apply_edit(CONV, Author::Me, &id(0), edit(4, None), T0), Ok(true));
        assert_eq!(store.find(CONV, &id(0)).unwrap().text(), Some("edit 4"));
    }

    #[test]
    fn hostile_edits_change_nothing() {
        let mut store = store();
        let other_conversation = ConversationId::from_bytes([2; 16]);
        let cases = [
            // The peer edits our message, another leaf or another contact
            // key edits the peer's.
            (CONV, peer_of(1), id(0), T0, Rejected::NotAuthor),
            (CONV, peer(0, &[1; 32]), id(1), T0, Rejected::NotAuthor),
            (CONV, peer_of(7), id(1), T0, Rejected::NotAuthor),
            (CONV, Author::Me, id(1), T0, Rejected::NotAuthor),
            (CONV, peer_of(1), id(2), T0, Rejected::NotEditable),
            (CONV, peer_of(1), id(1), T0 + EDIT_WINDOW_MS + 1, Rejected::EditWindowClosed),
            (CONV, peer_of(1), MessageId::from_bytes([0x77; 16]), T0, Rejected::UnknownTarget),
            (other_conversation, peer_of(1), id(1), T0, Rejected::UnknownTarget),
        ];
        for (conversation, author, target, at, why) in cases {
            assert_eq!(store.apply_edit(conversation, author, &target, edit(1, Some(9)), at), Err(why), "{why:?}");
        }
        assert!(store.dirty.is_empty());
        assert!(store.conversation(CONV).all(|r| r.edits.is_empty()));
        // The last instant of the window still counts.
        assert_eq!(store.apply_edit(CONV, peer_of(1), &id(1), edit(1, Some(9)), T0 + EDIT_WINDOW_MS), Ok(true));
        for n in 2..=MAX_EDITS {
            let n = u8::try_from(n).unwrap();
            assert_eq!(store.apply_edit(CONV, peer_of(1), &id(1), edit(n, Some(u64::from(n) + 9)), T0), Ok(true));
        }
        assert_eq!(store.apply_edit(CONV, peer_of(1), &id(1), edit(15, Some(99)), T0), Err(Rejected::TooManyEdits));
        assert_eq!(store.find(CONV, &id(1)).unwrap().edits.len(), MAX_EDITS);
    }

    #[test]
    fn the_window_starts_at_the_checkpoint_of_the_target() {
        let mut store = store();
        // A received message stored before checkpoint times were kept is
        // too old to tell: refused. One of ours not yet in the feed counts
        // from when we sent it.
        let mut old = record(1, 9);
        old.author = peer_of(1);
        old.sent_at_ms = T0 + 5;
        store.push(old).unwrap();
        assert_eq!(store.apply_edit(CONV, peer_of(1), &id(9), edit(1, Some(1)), T0 + 6), Err(Rejected::EditWindowClosed));
        let mut queued = record(1, 10);
        queued.sent_at_ms = T0;
        store.push(queued).unwrap();
        assert_eq!(store.apply_edit(CONV, Author::Me, &id(10), edit(1, None), T0 + EDIT_WINDOW_MS + 1), Err(Rejected::EditWindowClosed));
        assert_eq!(store.apply_edit(CONV, Author::Me, &id(10), edit(1, None), T0 + EDIT_WINDOW_MS), Ok(true));
    }

    #[test]
    fn own_edits_ordered_past_the_window_are_taken_back() {
        let mut store = store();
        store.apply_edit(CONV, Author::Me, &id(0), edit(1, None), T0 + 1_000).unwrap();
        store.apply_edit(CONV, Author::Me, &id(0), edit(2, None), T0 + 2_000).unwrap();
        let first = edit(1, None).id;
        assert_eq!(store.own_edit_committed(&first, Seq(40), T0 + 5_000), Some((CONV, id(0), Ok(()))));
        let late = edit(2, None).id;
        assert_eq!(
            store.own_edit_committed(&late, Seq(41), T0 + EDIT_WINDOW_MS + 1),
            Some((CONV, id(0), Err(Rejected::EditWindowClosed)))
        );
        let target = store.find(CONV, &id(0)).unwrap();
        assert_eq!(target.edits.len(), 1);
        assert_eq!((target.edits[0].seq, target.edits[0].committed_at_ms), (Some(Seq(40)), Some(T0 + 5_000)));
        assert_eq!(store.own_edit_committed(&MessageId::from_bytes([3; 16]), Seq(42), T0), None);
    }

    fn react(store: &mut MessageStore, author: Author, n: usize, add: bool) -> core::result::Result<bool, Rejected> {
        store.apply_reaction(CONV, author, &Reaction { target: id(1), emoji: emoji(n), add })
    }

    #[test]
    fn reactions_toggle_once_per_author_and_emoji() {
        let mut store = store();
        assert_eq!(react(&mut store, Author::Me, 0, true), Ok(true));
        assert_eq!(react(&mut store, Author::Me, 0, true), Ok(false), "added twice");
        assert_eq!(react(&mut store, peer_of(1), 0, true), Ok(true));
        assert_eq!(react(&mut store, Author::Me, 0, false), Ok(true));
        assert_eq!(react(&mut store, Author::Me, 0, false), Ok(false), "removed twice");
        let r = &store.find(CONV, &id(1)).unwrap().reactions;
        assert_eq!(r, &[ReactionRecord { author: peer_of(1), emoji: emoji(0) }]);
        // Any message of the conversation, any author; never another
        // conversation's.
        assert_eq!(store.apply_reaction(CONV, peer_of(1), &Reaction { target: id(0), emoji: emoji(1), add: true }), Ok(true));
        let stranger = ConversationId::from_bytes([2; 16]);
        assert_eq!(
            store.apply_reaction(stranger, peer_of(1), &Reaction { target: id(0), emoji: emoji(1), add: true }),
            Err(Rejected::UnknownTarget)
        );
    }

    #[test]
    fn a_reaction_flood_stays_bounded() {
        let mut store = store();
        let mut refused = 0;
        for n in 0..1_000 {
            let author = if n % 2 == 0 { Author::Me } else { peer_of(1) };
            match react(&mut store, author, n % 500, true) {
                Ok(_) => {}
                Err(why) => {
                    assert_eq!(why, Rejected::TooManyReactions);
                    refused += 1;
                }
            }
        }
        let record = store.find(CONV, &id(1)).unwrap();
        let distinct: BTreeSet<&Emoji> = record.reactions.iter().map(|r| &r.emoji).collect();
        assert_eq!(distinct.len(), MAX_REACTION_EMOJI);
        assert_eq!(record.reactions.len(), MAX_REACTION_EMOJI, "each emoji once, from the author who came first");
        // Emoji 64 to 499 refused in both rounds; the second round of the
        // first 64 repeats what each author already added.
        assert_eq!(refused, 2 * (500 - MAX_REACTION_EMOJI));
        // At the bound an emoji already there can still be added by the
        // other author, and a removal frees a place.
        let first = record.reactions[0].emoji.clone();
        let first_n = Emoji::listed().iter().position(|e| *e == first.as_str()).unwrap();
        assert_eq!(react(&mut store, peer_of(1), first_n, true), Ok(true));
        assert_eq!(react(&mut store, peer_of(1), 999, true), Err(Rejected::TooManyReactions));
        assert_eq!(react(&mut store, Author::Me, first_n, false), Ok(true));
        assert_eq!(react(&mut store, peer_of(1), first_n, false), Ok(true));
        assert_eq!(react(&mut store, peer_of(1), 999, true), Ok(true));
    }

    #[test]
    fn edits_and_reactions_round_trip_and_hostile_pages_are_refused() {
        let mut store = store();
        store.apply_edit(CONV, peer_of(1), &id(1), edit(1, Some(5)), T0).unwrap();
        react(&mut store, Author::Me, 3, true).unwrap();
        let page = store.owned_page((CONV, 0)).unwrap();
        let one = std::slice::from_ref(&page);
        assert_eq!(decode_pages(&encode_pages(one).unwrap()).unwrap(), one);

        let with = |f: &dyn Fn(&mut MessageRecord)| {
            let mut bad = page.clone();
            f(&mut bad.records[1]);
            encode_pages(&[bad]).unwrap()
        };
        let too_many_edits = with(&|r| r.edits = (0..=MAX_EDITS).map(|n| edit(u8::try_from(n).unwrap(), None)).collect());
        let twice = with(&|r| r.edits.push(r.edits[0].clone()));
        let empty_edit = with(&|r| r.edits[0].body.clear());
        let long_edit = with(&|r| r.edits[0].body = "q".repeat(crate::content::MAX_TEXT_BYTES + 1));
        let edit_of_itself = with(&|r| r.edits[0].id = r.id);
        let not_text = with(&|r| r.content = StoredContent::Unsupported { content_type: 99, schema: 1 });
        let same_reaction = with(&|r| r.reactions.push(r.reactions[0].clone()));
        let too_many_emoji = with(&|r| {
            r.reactions = (0..=MAX_REACTION_EMOJI).map(|n| ReactionRecord { author: Author::Me, emoji: emoji(n) }).collect();
        });
        for (name, bad) in [
            ("too many edits", too_many_edits),
            ("an edit twice", twice),
            ("empty edit", empty_edit),
            ("long edit", long_edit),
            ("edit of itself", edit_of_itself),
            ("edit of a non-text", not_text),
            ("same reaction twice", same_reaction),
            ("too many emoji", too_many_emoji),
        ] {
            assert!(decode_pages(&bad).is_err(), "{name}");
        }
        // An emoji outside the allow-list cannot even be encoded through
        // the type; its bytes written by hand are refused.
        let blob = encode_pages(&[page]).unwrap();
        let listed = Emoji::listed()[3].as_bytes();
        let at = blob.windows(listed.len()).position(|w| w == listed).unwrap();
        let mut forged = blob.clone();
        forged[at..at + 4].copy_from_slice(b"abcd");
        assert!(decode_pages(&forged).is_err());
    }

    fn expiring(n: u16, at: Option<u64>) -> MessageRecord {
        MessageRecord { expires_at_ms: at, ..record(1, n) }
    }

    fn gift(n: u16) -> MessageRecord {
        let mut r = record(1, n);
        r.content = StoredContent::BadgeGift { items: vec![("a".into(), Some(crate::model::GiftCode([0x5a; 16])))] };
        r.sent_at_ms = T0;
        r
    }

    fn codes_left(store: &MessageStore) -> usize {
        store.conversation(ConversationId::from_bytes([1; 16])).filter(|r| gift_end(r).is_some()).count()
    }

    #[test]
    fn codes_are_gone_after_refusal_expiry_removal_and_timer_and_after_a_restart() {
        let conv = ConversationId::from_bytes([1; 16]);
        let mut store = MessageStore::default();
        for n in 0..4 {
            let mut r = gift(n);
            r.expires_at_ms = (n == 3).then_some(T0 + 10);
            store.push(r).unwrap();
        }
        store.dirty.clear();
        assert!(store.erase_gift_codes(conv, &gift(0).id), "refused");
        store.remove_messages(conv, &[gift(1).id]);
        assert_eq!(store.purge_expired(T0 + 10), [(conv, gift(3).id)], "its timer");
        assert_eq!(codes_left(&store), 1);
        assert!(!store.dirty.is_empty(), "written again");
        // Reopened from its page: the end is found again.
        let page = store.owned_page((conv, 0)).unwrap();
        let mut store = MessageStore::default();
        store.insert(page).unwrap();
        assert_eq!(codes_left(&store), 1);
        assert_eq!(store.next_expiry(), Some(T0 + GIFT_LIFETIME_MS));
        assert!(!store.purge_gift_codes(T0 + GIFT_LIFETIME_MS - 1));
        assert!(store.purge_gift_codes(T0 + GIFT_LIFETIME_MS));
        assert_eq!((codes_left(&store), store.next_expiry()), (0, None));
        let page = store.owned_page((conv, 0)).unwrap();
        for r in &page.records {
            assert!(matches!(&r.content, StoredContent::BadgeGift { items } if items == &[("a".to_owned(), None)]));
        }
        assert!(!postcard::to_allocvec(&page.records).unwrap().windows(16).any(|w| w == [0x5a; 16]));
    }

    #[test]
    fn expired_records_leave_their_pages() {
        let mut store = MessageStore::default();
        // Page 0 full, page 1 with two records; four of them expire.
        for n in 0..202 {
            let at = match n {
                3 => Some(T0 + 60_000),
                7 | 200 => Some(T0 + 120_000),
                201 => Some(T0 + 3_600_000),
                _ => None,
            };
            store.push(expiring(n, at)).unwrap();
        }
        store.dirty.clear();
        assert_eq!(store.purge_expired(T0 + 59_999), []);
        assert!(store.dirty.is_empty());
        assert_eq!(store.purge_expired(T0 + 60_000), [(CONV, id(3))], "the instant itself counts");
        assert_eq!(store.dirty.iter().copied().collect::<Vec<_>>(), [(CONV, 0)]);
        assert_eq!(store.purge_expired(T0 + 120_000), [(CONV, id(7)), (CONV, id(200))]);
        assert_eq!(store.count(CONV), 199);
        assert!(store.find(CONV, &id(3)).is_none() && store.find(CONV, &id(200)).is_none());
        // The last record of page 1: the page goes, and its key stays
        // marked so the vault deletes it.
        store.dirty.clear();
        assert_eq!(store.purge_expired(u64::MAX), [(CONV, id(201))]);
        assert!(!store.pages.contains_key(&(CONV, 1)));
        assert_eq!(store.dirty.iter().copied().collect::<Vec<_>>(), [(CONV, 1)]);
        assert!(store.expiries.is_empty());
        let page = store.page((CONV, 0)).unwrap();
        assert!(page.records.iter().all(|r| r.expires_at_ms.is_none()));
    }

    #[test]
    fn an_erased_message_leaves_the_search_index() {
        use crate::search::query_terms;
        let mut store = MessageStore::default();
        store.push(expiring(5, Some(T0))).unwrap();
        store.push(expiring(6, None)).unwrap();
        let found = |store: &MessageStore, text: &str| store.index.search(&query_terms(text), None, 10);
        assert_eq!(found(&store, "m5"), [(CONV, id(5))]);
        assert_eq!(store.purge_expired(T0), [(CONV, id(5))]);
        assert_eq!(found(&store, "m5"), [], "a disappearing message must not stay searchable");
        assert_eq!(found(&store, "m6"), [(CONV, id(6))]);
        assert_eq!(store.index.len(), 1);
    }

    #[test]
    fn only_the_author_deletes_for_everyone_within_the_window() {
        use crate::search::query_terms;
        let mut store = store();
        let thumbs = Emoji::parse("\u{1f44d}").unwrap();
        store.apply_reaction(CONV, peer_of(1), &Reaction { target: id(0), emoji: thumbs, add: true }).unwrap();
        store.apply_edit(CONV, Author::Me, &id(0), edit(1, Some(10)), T0).unwrap();
        // A forged delete (valid MLS, not the author), a late one, an
        // unknown target: nothing changes.
        assert_eq!(store.delete(CONV, peer_of(1), &id(0), T0), Err(Rejected::NotAuthor));
        assert_eq!(store.delete(CONV, Author::Me, &id(0), T0 + EDIT_WINDOW_MS + 1), Err(Rejected::EditWindowClosed));
        assert_eq!(store.delete(CONV, Author::Me, &MessageId::from_bytes([9; 16]), T0), Err(Rejected::UnknownTarget));
        assert_eq!(store.find(CONV, &id(0)).unwrap().text(), Some("edit 1"));
        store.dirty.clear();
        assert_eq!(store.delete(CONV, Author::Me, &id(0), T0 + EDIT_WINDOW_MS), Ok(true));
        let gone = store.find(CONV, &id(0)).unwrap();
        assert_eq!((&gone.content, gone.edits.len(), gone.reactions.len()), (&StoredContent::Deleted, 0, 0));
        assert_eq!(gone.text(), None);
        assert_eq!(store.dirty.len(), 1);
        assert_eq!(store.index.search(&query_terms("edit"), None, 10), []);
        assert_eq!(store.index.search(&query_terms("m0"), None, 10), []);
        assert_eq!(store.delete(CONV, Author::Me, &id(0), T0), Ok(false), "a second delete is a duplicate");
        // A contact deletes its own, under the checkpoint time.
        assert_eq!(store.delete(CONV, peer_of(1), &id(1), T0 + 5), Ok(true));
        // Tombstones round-trip.
        let page = store.page((CONV, 0)).unwrap();
        let blob = encode_pages(std::slice::from_ref(&page)).unwrap();
        let decoded = decode_pages(&blob).unwrap();
        assert_eq!((decoded.len(), decoded[0].conversation, decoded[0].index, &decoded[0].records[..]), (1, page.conversation, page.index, page.records));
    }

    /// A file deleted for everyone leaves no description behind: a page
    /// holding one beside a tombstone would not load again.
    #[test]
    fn a_deleted_file_with_a_description_leaves_a_page_that_loads() {
        let mut store = MessageStore::default();
        let mut file = record(1, 0);
        file.content = StoredContent::Attachment { full: crate::model::StoredPart { manifest: vec![1], replica: None }, thumbnail: None };
        file.committed_at_ms = Some(T0);
        file.extras.meta.alt_text = Some("a chart".into());
        store.push(file).unwrap();
        assert!(decode_pages(&encode_pages(&[store.page((CONV, 0)).unwrap()]).unwrap()).is_ok());
        assert_eq!(store.delete(CONV, Author::Me, &id(0), T0), Ok(true));
        let blob = encode_pages(&[store.page((CONV, 0)).unwrap()]).unwrap();
        assert!(decode_pages(&blob).unwrap()[0].records[0].extras.meta.is_empty());
    }

    #[test]
    fn an_expiry_moved_or_removed_is_not_purged_at_the_old_time() {
        let mut store = MessageStore::default();
        let other = ConversationId::from_bytes([2; 16]);
        store.push(expiring(0, Some(T0))).unwrap();
        store.push(expiring(1, Some(T0))).unwrap();
        store.push(MessageRecord { expires_at_ms: Some(T0), ..record(2, 1) }).unwrap();
        // Our message took its checkpoint, later than its provisional
        // time; the other conversation was removed.
        store.set_expiry(CONV, &id(0), Some(T0 + 10));
        store.remove_conversation(other);
        assert_eq!(store.purge_expired(T0), [(CONV, id(1))]);
        assert_eq!(store.purge_expired(T0 + 9), []);
        assert_eq!(store.purge_expired(T0 + 10), [(CONV, id(0))]);
        store.push(expiring(2, Some(T0 + 20))).unwrap();
        store.set_expiry(CONV, &id(2), None);
        assert_eq!(store.purge_expired(u64::MAX), []);
        assert_eq!(store.count(CONV), 1);
        assert_eq!(store.count(other), 0);
    }

    #[test]
    fn timer_lines_and_expiries_round_trip_and_a_timer_line_never_expires() {
        let line = MessageRecord {
            content: StoredContent::ExpiryChange { timer: crate::model::ExpiryTimer::Min1 },
            ..record(1, 0)
        };
        let page = MessagePage { conversation: CONV, index: 0, records: vec![line.clone(), expiring(1, Some(T0))] };
        let blob = encode_pages(std::slice::from_ref(&page)).unwrap();
        assert_eq!(decode_pages(&blob).unwrap(), std::slice::from_ref(&page));
        let mut expiring_line = page.clone();
        expiring_line.records[0].expires_at_ms = Some(T0);
        assert!(decode_pages(&encode_pages(&[expiring_line]).unwrap()).is_err());
    }

    proptest::proptest! {
        /// Any sequence of reactions and edits leaves a record that the
        /// store's own decoder accepts.
        #[test]
        fn any_changes_leave_a_valid_page(ops in proptest::collection::vec((0u8..4, 0usize..80, proptest::prelude::any::<bool>()), 0..300)) {
            let mut store = store();
            for (i, (who, n, add)) in ops.into_iter().enumerate() {
                let author = match who { 0 => Author::Me, 1 => peer_of(1), 2 => peer(0, &[1; 32]), _ => peer_of(9) };
                let _ = react(&mut store, author, n, add);
                let seq = u64::try_from(i).unwrap();
                let change = EditRecord { id: MessageId::from_bytes([u8::try_from(i % 256).unwrap(); 16]), seq: Some(Seq(seq)), ..edit(1, None) };
                let _ = store.apply_edit(CONV, author, &id(u16::from(who % 2)), change, T0 + seq);
            }
            let pages: Vec<MessagePage> = store.pages.keys().filter_map(|k| store.owned_page(*k)).collect();
            proptest::prop_assert_eq!(decode_pages(&encode_pages(&pages).unwrap()).unwrap(), pages);
        }

        #[test]
        fn arbitrary_blobs_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let blob = [STORE_MAGIC.as_slice(), &STORE_VERSION.to_be_bytes(), &bytes].concat();
            if let Ok(pages) = decode_pages(&blob) {
                proptest::prop_assert_eq!(decode_pages(&encode_pages(&pages).unwrap()).unwrap(), pages);
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(10_000))]

        /// Pages encoded from the store's records are the bytes of the
        /// copies encoded before.
        #[test]
        fn borrowed_pages_encode_as_copies(ops in proptest::collection::vec((0u8..4, 0usize..80, proptest::prelude::any::<bool>(), 0u16..300), 0..40)) {
            let mut store = store();
            for (i, (who, n, add, extra)) in ops.into_iter().enumerate() {
                let author = match who { 0 => Author::Me, 1 => peer_of(1), 2 => peer(0, &[1; 32]), _ => peer_of(9) };
                let _ = react(&mut store, author, n, add);
                let seq = u64::try_from(i).unwrap();
                let change = EditRecord { id: MessageId::from_bytes([u8::try_from(i % 256).unwrap(); 16]), seq: Some(Seq(seq)), ..edit(1, None) };
                let _ = store.apply_edit(CONV, author, &id(u16::from(who % 2)), change, T0 + seq);
                // An id of its own each time: the store refuses one it holds.
                let first = 1000 + u16::try_from(i).unwrap() * 8;
                for k in 0..extra % 8 {
                    store.push(record(1 + u8::from(add), first + k)).unwrap();
                }
            }
            for key in store.pages.keys() {
                let old = encode_pages(std::slice::from_ref(&store.owned_page(*key).unwrap())).unwrap();
                proptest::prop_assert_eq!(encode_pages(&[store.page(*key).unwrap()]).unwrap(), old);
            }
            let all: Vec<MessagePage> = store.pages.keys().filter_map(|k| store.owned_page(*k)).collect();
            let refs: Vec<PageRef<'_>> = store.pages.keys().filter_map(|k| store.page(*k)).collect();
            proptest::prop_assert_eq!(encode_pages(&refs).unwrap(), encode_pages(&all).unwrap());
        }
    }
}

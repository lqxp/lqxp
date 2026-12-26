//! Shared media of a conversation: the kept messages that carry
//! photos, videos, files, voice memos or links, read from the message
//! store of this device. Nothing here talks to a server, and a link is
//! only ever text: it is never fetched.

use super::Client;
use crate::model::{
    https_link, FileKind, MessageRecord, SharedMediaItem, SharedMediaKind, SharedMediaPage, SharedMediaQuery,
    StoredContent, MAX_URL_BYTES,
};
use crate::{CoreError, Result};

/// Most messages one page returns.
pub const MAX_SHARED_MEDIA_PAGE: u32 = 100;
/// Most links listed for one message.
pub const MAX_LINKS_PER_MESSAGE: usize = 16;

/// The `https` links written in `text`, in order, each once, at most
/// [`MAX_LINKS_PER_MESSAGE`]. A link starts a word (after an opening mark
/// at most) at `https://` and runs to the next space, quote or angle
/// bracket; closing punctuation after it is not part of it. Each candidate must pass [`https_link`], the rule of
/// profile links: no other scheme, no user info, ASCII only.
#[must_use]
pub fn links_in(text: &str) -> Vec<String> {
    let mut links: Vec<String> = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"')) {
        let Some(start) = token.find("https://") else { continue };
        // Only an opening mark may stand before it, as in "(https://x" or
        // "[label](https://x": "javascript://https://x" is not a link.
        if token[..start].chars().next_back().is_some_and(|c| !matches!(c, '(' | '[' | '*' | '_' | '~' | '|' | '\'')) {
            continue;
        }
        let mut link = &token[start..];
        loop {
            let unbalanced = link.ends_with(')') && link.matches(')').count() > link.matches('(').count();
            let cut = unbalanced || link.ends_with(['.', ',', ';', ':', '!', '?', '\'', '*', '_', '~', '|', ']']);
            if !cut {
                break;
            }
            link = &link[..link.len() - 1];
        }
        if https_link(link, MAX_URL_BYTES) && !links.iter().any(|l| l == link) {
            links.push(link.to_owned());
            if links.len() == MAX_LINKS_PER_MESSAGE {
                break;
            }
        }
    }
    links
}

impl Client {
    /// One page of a conversation's shared media of `query.kind`, newest
    /// first. Deleted and expired messages and view-once files are left
    /// out; a conversation this account is not in gives an empty page.
    /// Reads the message store only.
    ///
    /// # Errors
    /// `Invalid` for a limit outside 1 to 100, `NotFound` when `before`
    /// is not a message of the conversation (it was deleted meanwhile:
    /// start again from the newest).
    pub fn shared_media(&self, query: &SharedMediaQuery) -> Result<SharedMediaPage> {
        if query.limit == 0 || query.limit > MAX_SHARED_MEDIA_PAGE {
            return Err(CoreError::Invalid);
        }
        let limit = usize::try_from(query.limit).map_err(|_| CoreError::Invalid)?;
        let conversation = query.conversation;
        let member = self.is_group(conversation)
            || self.state.contacts.iter().any(|c| Self::conversation_of(&c.id).ok() == Some(conversation));
        if !member {
            return Ok(SharedMediaPage { items: Vec::new(), next: None });
        }
        // one pass over the conversation's kept records per page
        // (the store is the index). Keep a per-kind id list beside the
        // search index if a conversation ever holds enough to feel it.
        let mut newest_first = self.messages.conversation(conversation).rev();
        if let Some(before) = query.before {
            if !newest_first.by_ref().any(|r| r.id == before) {
                return Err(CoreError::NotFound);
            }
        }
        let now = self.now();
        let mut found: Vec<(&MessageRecord, Vec<String>)> = newest_first
            .filter(|r| r.expires_at_ms.is_none_or(|at| at > now) && !r.extras.flags.view_once)
            .filter_map(|r| shared(r, query.kind).map(|links| (r, links)))
            .take(limit + 1)
            .collect();
        let more = found.len() > limit;
        found.truncate(limit);
        let next = if more { found.last().map(|(r, _)| r.id) } else { None };
        let records: Vec<MessageRecord> = found.iter().map(|(r, _)| (*r).clone()).collect();
        let items = self
            .message_views(&records)
            .into_iter()
            .zip(found)
            .map(|(message, (_, links))| SharedMediaItem { message, links })
            .collect();
        Ok(SharedMediaPage { items, next })
    }
}

/// The links to list with `record` when it belongs to `kind` (none for a
/// file), `None` when it does not belong.
fn shared(record: &MessageRecord, kind: SharedMediaKind) -> Option<Vec<String>> {
    match (&record.content, kind) {
        (StoredContent::Text { .. }, SharedMediaKind::Links) => Some(links_in(record.text()?)).filter(|l| !l.is_empty()),
        (StoredContent::Attachment { full, .. }, _) => {
            let of = match full.manifest().ok()?.kind() {
                FileKind::Image | FileKind::Video => SharedMediaKind::Media,
                FileKind::File | FileKind::Audio => SharedMediaKind::Files,
                FileKind::Voice => SharedMediaKind::Voice,
                FileKind::Avatar => return None,
            };
            (of == kind).then(Vec::new)
        }
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use async_trait::async_trait;
    use futures::future::LocalBoxFuture;

    use super::*;
    use crate::attachment::{AttachmentTtl, ClaimedMime, ExpiryHour, FileInfo, FileName, MediaInfo, ReplicaCount, Upload};
    use crate::client::bench::NOW_MS;
    use crate::client::state::{Contact, ContactState, MessageStatus};
    use crate::client::{ClientConfig, Platform, Socket};
    use crate::model::{
        AppContent, Author, ContactKeyId, ConversationId, EditRecord, GroupKind, MessageFlags, MessageId, RecordExtras, Seq, StoredPart,
        TextFormat,
    };

    /// A platform that counts every request it is asked for and makes none.
    struct Counting(Rc<Cell<u32>>);

    #[async_trait(?Send)]
    impl Platform for Counting {
        async fn connect(&self, _url: &str) -> Result<Box<dyn Socket>> {
            self.0.set(self.0.get() + 1);
            Err(CoreError::Network("offline"))
        }
        async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
            self.0.set(self.0.get() + 1);
            Err(CoreError::Network("offline"))
        }
        fn now_ms(&self) -> u64 {
            NOW_MS
        }
        fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    fn client() -> (Client, Rc<Cell<u32>>) {
        let requests = Rc::new(Cell::new(0));
        let config: ClientConfig = serde_json::from_str(include_str!("../../tests/data/v1/client-config.json")).unwrap();
        (Client::new(config, Box::new(Counting(requests.clone())), None).unwrap(), requests)
    }

    /// A one-to-one conversation the client is in.
    fn contact(client: &mut Client, n: u8) -> ConversationId {
        let conversation = ConversationId::from_bytes([n; 16]);
        client.state.contacts.push(Contact {
            id: conversation.to_text(),
            group_id: vec![n],
            peer_ik: [n; 32],
            display_name: String::new(),
            verified: false,
            state: ContactState::Active,
            created_ms: NOW_MS,
        });
        conversation
    }

    fn id(n: u64) -> MessageId {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        MessageId::from_bytes(bytes)
    }

    fn text(body: &str) -> StoredContent {
        StoredContent::Text {
            body: body.into(),
            format: TextFormat::Plain,
            reply_to: None,
            thread_root: None,
            mentions: Vec::new(),
            everyone: false,
        }
    }

    fn file(kind: FileKind) -> StoredContent {
        let media = (kind == FileKind::Voice).then(|| MediaInfo::new(kind, 1_000, vec![1; 8]).unwrap());
        let name = (kind == FileKind::File).then(|| FileName::parse("notes.pdf").unwrap());
        let info = FileInfo { kind, mime: ClaimedMime::parse("application/octet-stream").unwrap(), name, media };
        let expiry = ExpiryHour::after(NOW_MS, AttachmentTtl::DEFAULT).unwrap();
        let upload = Upload::prepare_file(b"bytes", info, &[1], ReplicaCount::new(1).unwrap(), expiry).unwrap();
        StoredContent::Attachment { full: StoredPart { manifest: upload.manifest().encode().to_vec(), replica: None }, thumbnail: None }
    }

    fn record(conversation: ConversationId, n: u64, content: StoredContent) -> MessageRecord {
        MessageRecord {
            id: id(n),
            conversation,
            author: Author::Peer { leaf: 1, contact_key: ContactKeyId::from_bytes([7; 32]) },
            content,
            sent_at_ms: n,
            seq: Some(Seq(n)),
            status: MessageStatus::Received,
            committed_at_ms: Some(n),
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: RecordExtras::default(),
        }
    }

    fn page(client: &Client, conversation: ConversationId, kind: SharedMediaKind, before: Option<MessageId>, limit: u32) -> SharedMediaPage {
        client.shared_media(&SharedMediaQuery { conversation, kind, before, limit }).unwrap()
    }

    fn ids(client: &Client, conversation: ConversationId, kind: SharedMediaKind) -> Vec<MessageId> {
        page(client, conversation, kind, None, 100).items.into_iter().map(|i| i.message.id).collect()
    }

    const KINDS: [SharedMediaKind; 4] = [SharedMediaKind::Media, SharedMediaKind::Files, SharedMediaKind::Links, SharedMediaKind::Voice];

    #[test]
    fn each_kind_lists_its_messages_newest_first() {
        let (mut c, _) = client();
        let conv = contact(&mut c, 1);
        let contents = [
            file(FileKind::Image),
            text("no link here"),
            file(FileKind::Video),
            file(FileKind::File),
            file(FileKind::Audio),
            file(FileKind::Voice),
            text("see https://example.org/a and https://example.org/b"),
            file(FileKind::Image),
            file(FileKind::Avatar),
        ];
        for (n, content) in contents.into_iter().enumerate() {
            c.messages.push(record(conv, n as u64 + 1, content)).unwrap();
        }
        assert_eq!(ids(&c, conv, SharedMediaKind::Media), [id(8), id(3), id(1)]);
        assert_eq!(ids(&c, conv, SharedMediaKind::Files), [id(5), id(4)]);
        assert_eq!(ids(&c, conv, SharedMediaKind::Voice), [id(6)]);
        let links = page(&c, conv, SharedMediaKind::Links, None, 100);
        assert_eq!(links.items.len(), 1);
        assert_eq!(links.items[0].message.id, id(7));
        assert_eq!(links.items[0].links, ["https://example.org/a", "https://example.org/b"]);
        let photos = page(&c, conv, SharedMediaKind::Media, None, 100);
        assert!(photos.items.iter().all(|i| i.links.is_empty()));
        assert!(matches!(&photos.items[0].message.content, AppContent::Attachment(a) if a.kind == FileKind::Image));
        let files = page(&c, conv, SharedMediaKind::Files, None, 100);
        assert!(matches!(&files.items[1].message.content, AppContent::Attachment(a) if a.name.as_deref() == Some("notes.pdf")));
    }

    #[test]
    fn pages_follow_each_other_without_gap_or_repeat() {
        let (mut c, _) = client();
        let conv = contact(&mut c, 1);
        for n in 1..=7 {
            // A text between every two photos: pages count photos, not records.
            c.messages.push(record(conv, 2 * n, file(FileKind::Image))).unwrap();
            c.messages.push(record(conv, 2 * n + 1, text("hello"))).unwrap();
        }
        let mut seen = Vec::new();
        let mut before = None;
        let mut pages = 0;
        loop {
            let p = page(&c, conv, SharedMediaKind::Media, before, 3);
            assert!(p.items.len() <= 3);
            seen.extend(p.items.iter().map(|i| i.message.id));
            pages += 1;
            match p.next {
                Some(next) => before = Some(next),
                None => break,
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(seen, (1..=7).rev().map(|n| id(2 * n)).collect::<Vec<_>>());
        // Exactly one full page: no `next` pointing at an empty page.
        let all = page(&c, conv, SharedMediaKind::Media, None, 7);
        assert_eq!((all.items.len(), all.next), (7, None));
    }

    #[test]
    fn bad_limits_and_unknown_cursors_are_refused() {
        let (mut c, _) = client();
        let conv = contact(&mut c, 1);
        c.messages.push(record(conv, 1, file(FileKind::Image))).unwrap();
        for limit in [0, MAX_SHARED_MEDIA_PAGE + 1, u32::MAX] {
            let q = SharedMediaQuery { conversation: conv, kind: SharedMediaKind::Media, before: None, limit };
            assert_eq!(c.shared_media(&q).unwrap_err(), CoreError::Invalid, "{limit}");
        }
        let q = SharedMediaQuery { conversation: conv, kind: SharedMediaKind::Media, before: Some(id(99)), limit: 10 };
        assert_eq!(c.shared_media(&q).unwrap_err(), CoreError::NotFound);
    }

    #[test]
    fn deleted_expired_and_view_once_messages_never_appear() {
        let (mut c, _) = client();
        let conv = contact(&mut c, 1);
        let kept = [file(FileKind::Image), file(FileKind::File), file(FileKind::Voice), text("https://example.org")];
        for (n, content) in kept.iter().cloned().enumerate() {
            c.messages.push(record(conv, n as u64 + 1, content)).unwrap();
        }
        // The same four, deleted for everyone.
        for n in 11..=14 {
            c.messages.push(record(conv, n, StoredContent::Deleted)).unwrap();
        }
        // Past their timer (the store has not purged them yet), and one with time left.
        for (n, content) in kept.iter().cloned().enumerate() {
            let mut r = record(conv, n as u64 + 21, content);
            r.expires_at_ms = Some(if n == 0 { NOW_MS - 1 } else { NOW_MS });
            c.messages.push(r).unwrap();
        }
        let mut alive = record(conv, 31, file(FileKind::Image));
        alive.expires_at_ms = Some(NOW_MS + 1);
        c.messages.push(alive).unwrap();
        // View once: a photo and a voice memo.
        for (n, kind) in [(41, FileKind::Image), (42, FileKind::Video), (43, FileKind::Voice)] {
            let mut r = record(conv, n, file(kind));
            r.extras.flags = MessageFlags { view_once: true, ..MessageFlags::default() };
            c.messages.push(r).unwrap();
        }
        assert_eq!(ids(&c, conv, SharedMediaKind::Media), [id(31), id(1)]);
        assert_eq!(ids(&c, conv, SharedMediaKind::Files), [id(2)]);
        assert_eq!(ids(&c, conv, SharedMediaKind::Voice), [id(3)]);
        assert_eq!(ids(&c, conv, SharedMediaKind::Links), [id(4)]);

        // Deleting the photo takes it out.
        c.messages.get_mut(conv, &id(1)).unwrap().content = StoredContent::Deleted;
        assert_eq!(ids(&c, conv, SharedMediaKind::Media), [id(31)]);
    }

    #[test]
    fn a_conversation_we_are_not_in_gives_nothing() {
        let (mut c, _) = client();
        let ours = contact(&mut c, 1);
        let other = contact(&mut c, 2);
        // Records of a conversation with no contact and no group behind it
        // (a group we left, a forged id).
        let gone = ConversationId::from_bytes([9; 16]);
        for conv in [ours, other, gone] {
            for (n, content) in [file(FileKind::Image), file(FileKind::File), file(FileKind::Voice), text("https://example.org")].into_iter().enumerate() {
                c.messages.push(record(conv, u64::from(conv.as_bytes()[0]) * 10 + n as u64, content)).unwrap();
            }
        }
        for kind in KINDS {
            assert_eq!(page(&c, gone, kind, None, 100), SharedMediaPage { items: Vec::new(), next: None }, "{kind:?}");
            // And one conversation never shows another's.
            assert!(page(&c, ours, kind, None, 100).items.iter().all(|i| i.message.conversation == ours));
            assert_eq!(page(&c, ours, kind, None, 100).items.len(), 1);
        }
        // Once the contact is removed, nothing of it is listed.
        c.state.contacts.retain(|x| x.id != other.to_text());
        for kind in KINDS {
            assert!(page(&c, other, kind, None, 100).items.is_empty(), "{kind:?}");
        }
    }

    #[test]
    fn a_group_lists_its_media_too() {
        let (mut c, _) = client();
        let group = c.create_group("Club", GroupKind::Classic).unwrap();
        c.messages.push(record(group, 1, file(FileKind::Image))).unwrap();
        c.messages.push(record(group, 2, text("https://example.org/club"))).unwrap();
        c.messages.push(record(group, 3, file(FileKind::Voice))).unwrap();
        assert_eq!(ids(&c, group, SharedMediaKind::Media), [id(1)]);
        assert_eq!(ids(&c, group, SharedMediaKind::Links), [id(2)]);
        assert_eq!(ids(&c, group, SharedMediaKind::Voice), [id(3)]);
        assert!(ids(&c, group, SharedMediaKind::Files).is_empty());
    }

    #[test]
    fn an_edited_text_lists_the_links_it_has_now() {
        let (mut c, _) = client();
        let conv = contact(&mut c, 1);
        let mut r = record(conv, 1, text("https://old.example"));
        r.edits.push(EditRecord { id: id(2), body: "https://new.example".into(), sent_at_ms: 2, seq: None, committed_at_ms: None });
        let mut dropped = record(conv, 3, text("https://gone.example"));
        dropped.edits.push(EditRecord { id: id(4), body: "no link now".into(), sent_at_ms: 4, seq: None, committed_at_ms: None });
        c.messages.push(r).unwrap();
        c.messages.push(dropped).unwrap();
        let p = page(&c, conv, SharedMediaKind::Links, None, 100);
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].links, ["https://new.example"]);
    }

    #[test]
    fn only_plain_https_links_are_links() {
        for (text, expected) in [
            ("https://example.org", vec!["https://example.org"]),
            ("read https://example.org/a?b=c#d.", vec!["https://example.org/a?b=c#d"]),
            ("(https://example.org/x), then", vec!["https://example.org/x"]),
            ("[label](https://example.org/md)", vec!["https://example.org/md"]),
            ("<https://example.org/angle>", vec!["https://example.org/angle"]),
            ("https://en.wikipedia.org/wiki/Rust_(language)", vec!["https://en.wikipedia.org/wiki/Rust_(language)"]),
            ("**https://example.org/bold**", vec!["https://example.org/bold"]),
            ("https://a.example https://a.example https://b.example:8443/", vec!["https://a.example", "https://b.example:8443/"]),
            ("line\nhttps://example.org/nl\tend", vec!["https://example.org/nl"]),
            ("https://xn--bcher-kva.example/", vec!["https://xn--bcher-kva.example/"]),
            // Hostile or not a link.
            ("https://bank.example@evil.example/login", vec![]),
            ("https://user:secret@evil.example", vec![]),
            ("https://bank.example%40evil.example", vec![]),
            ("http://example.org", vec![]),
            ("HTTPS://EXAMPLE.ORG", vec![]),
            ("javascript:alert(1)", vec![]),
            ("javascript://https://example.org", vec![]),
            ("data:text/html,https://example.org", vec![]),
            ("xhttps://example.org", vec![]),
            ("file:///etc/passwd ftp://example.org mailto:a@example.org tel:112", vec![]),
            ("https://", vec![]),
            ("https:///path", vec![]),
            ("https://-bad.example", vec![]),
            ("https://exa_mple.org", vec![]),
            ("https://example.org:port", vec![]),
            ("https://example.org:123456", vec![]),
            ("https://[::1]/", vec![]),
            ("https://b\u{fc}cher.example", vec![]),
            ("https://example.org/\u{202e}gpj.exe", vec![]),
            ("https://exаmple.org", vec![]),
            ("https://example.org\u{0}/x", vec![]),
            ("", vec![]),
        ] {
            assert_eq!(links_in(text), expected, "{text:?}");
        }
        // Past 512 bytes it is not listed.
        let long = format!("https://example.org/{}", "a".repeat(MAX_URL_BYTES));
        assert!(links_in(&long).is_empty());
        let fits = format!("https://example.org/{}", "a".repeat(MAX_URL_BYTES - 20));
        assert_eq!(links_in(&fits), std::slice::from_ref(&fits));
    }

    #[test]
    fn a_huge_text_costs_one_pass_and_lists_few_links() {
        // Far over what a message carries (1 024 bytes): the store could
        // hold older or forged pages.
        let many: String = (0..200_000).map(|n| format!("https://h{n}.example ")).collect();
        let links = links_in(&many);
        assert_eq!(links.len(), MAX_LINKS_PER_MESSAGE);
        assert_eq!(links[0], "https://h0.example");
        let parens = format!("https://example.org/{}", ")".repeat(400));
        assert_eq!(links_in(&parens), ["https://example.org/"]);
        let noise = "https://".repeat(500_000);
        assert!(links_in(&noise).is_empty());
        let one_word = format!("{}https://example.org", "(".repeat(1_000_000));
        assert_eq!(links_in(&one_word), ["https://example.org"]);
    }

    #[test]
    fn listing_links_makes_no_request() {
        let (mut c, requests) = client();
        let conv = contact(&mut c, 1);
        c.messages.push(record(conv, 1, text("https://tracker.example/pixel.png?who=me"))).unwrap();
        c.messages.push(record(conv, 2, text("[x](https://tracker.example/two)"))).unwrap();
        c.messages.push(record(conv, 3, file(FileKind::Image))).unwrap();
        let before = (c.media().uploads.len(), c.media_memory_bytes());
        for kind in KINDS {
            let p = page(&c, conv, kind, None, 100);
            assert!(!p.items.is_empty() || kind == SharedMediaKind::Files || kind == SharedMediaKind::Voice);
        }
        assert_eq!(page(&c, conv, SharedMediaKind::Links, None, 100).items.len(), 2);
        // `shared_media` takes `&self` and is not async: it cannot queue a
        // download or open a socket. The platform saw nothing either.
        assert_eq!(requests.get(), 0);
        assert_eq!((c.media().uploads.len(), c.media_memory_bytes()), before);
        assert!(c.drain_events().is_empty());
    }
}

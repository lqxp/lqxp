//! Uploads across restarts, stopped uploads, erased media and automatic
//! downloads, on a client with no network. The planes tests
//! (`group_files`, `attachments`) run the transfers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::rc::Rc;

use async_trait::async_trait;
use futures::future::{FutureExt as _, LocalBoxFuture};

use super::*;
use crate::client::bench::NOW_MS;
use crate::client::state::{Contact, ContactState, KeyApproval};
use crate::client::{ClientConfig, Platform, Socket};
use crate::model::{ContactKeyId, NetworkKind};

/// Nothing waits offline.
fn block_on<T>(work: impl std::future::Future<Output = T>) -> T {
    work.now_or_never().unwrap()
}

struct Offline(Rc<Cell<u64>>);

#[async_trait(?Send)]
impl Platform for Offline {
    async fn connect(&self, _url: &str) -> Result<Box<dyn Socket>> {
        Err(CoreError::Network("offline"))
    }
    async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
        Err(CoreError::Network("offline"))
    }
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
    fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

/// A device: its client, its vault, its clock.
struct Phone {
    client: Client,
    vault: HashMap<(MediaId, u32), Vec<u8>>,
    clock: Rc<Cell<u64>>,
}

fn open(state: Option<&[u8]>, clock: &Rc<Cell<u64>>) -> Client {
    let config: ClientConfig = serde_json::from_str(include_str!("../../../tests/data/v1/client-config.json")).unwrap();
    Client::new(config, Box::new(Offline(clock.clone())), state).unwrap()
}

fn chat(n: u8) -> ConversationId {
    ConversationId::from_bytes([n; 16])
}

fn id(n: u64) -> MessageId {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    MessageId::from_bytes(bytes)
}

fn upload_of(data: &[u8]) -> Upload {
    let info = FileInfo { kind: FileKind::File, mime: ClaimedMime::parse("application/octet-stream").unwrap(), name: None, media: None };
    let expiry = ExpiryHour::after(NOW_MS, AttachmentTtl::DEFAULT).unwrap();
    Upload::prepare_file(data, info, &[1], ReplicaCount::new(4).unwrap(), expiry).unwrap()
}

fn record(conversation: ConversationId, id: MessageId, author: Author, content: StoredContent) -> MessageRecord {
    MessageRecord {
        id,
        conversation,
        author,
        content,
        sent_at_ms: NOW_MS,
        seq: None,
        status: if author == Author::Me { MessageStatus::Pending } else { MessageStatus::Received },
        committed_at_ms: None,
        edits: Vec::new(),
        reactions: Vec::new(),
        expires_at_ms: None,
        extras: RecordExtras::default(),
    }
}

fn text(body: &str) -> StoredContent {
    StoredContent::Text {
        body: body.into(),
        format: crate::model::TextFormat::Plain,
        reply_to: None,
        thread_root: None,
        mentions: Vec::new(),
        everyone: false,
    }
}

const MALLORY: Author = Author::Peer { leaf: 1, contact_key: ContactKeyId::from_bytes([7; 32]) };

impl Phone {
    fn new() -> Self {
        let clock = Rc::new(Cell::new(NOW_MS));
        let mut client = open(None, &clock);
        for n in [1u8, 2] {
            client.state.contacts.push(Contact {
                id: chat(n).to_text(),
                group_id: vec![n],
                peer_ik: [n; 32],
                display_name: String::new(),
                verified: false,
                state: ContactState::Active,
                created_ms: NOW_MS,
            });
        }
        Self { client, vault: HashMap::new(), clock }
    }

    /// What `send_attachment` leaves, without a group to seal for.
    fn send(&mut self, conversation: ConversationId, n: u64, data: &[u8]) -> MessageId {
        let (message, mut upload) = (id(n), upload_of(data));
        let content = StoredContent::Attachment { full: StoredPart { manifest: upload.manifest().encode().to_vec(), replica: None }, thumbnail: None };
        self.client.store_message(record(conversation, message, Author::Me, content)).unwrap();
        self.client.cache_part(conversation, message, MediaPart::Full, FileKind::File, data).unwrap();
        let full_links = upload.take_links().unwrap();
        let full = upload.encode().to_vec();
        self.client.media_mut().uploads.push(OutgoingUpload { message, sent: None, conversation, full, thumbnail: None, stopped: None, resuming: false });
        self.client.media_mut().cache.pin(&message, true);
        let source = UploadSource { since_ms: self.client.now(), full: Zeroizing::new(data.to_vec()), full_links, thumbnail: None };
        if self.client.source_fits(source.len()) {
            self.client.transfers.sources.insert(message, source);
        }
        message
    }

    fn store(&mut self) {
        for blob in self.client.export_media_blobs() {
            match blob.bytes {
                Some(bytes) => drop(self.vault.insert((blob.media, blob.piece), bytes)),
                None => self.vault.retain(|(media, _), _| *media != blob.media),
            }
        }
    }

    /// The process ends, and starts again from what was stored.
    fn restart(&mut self) {
        self.store();
        let (state, pages) = (self.client.export_state().unwrap(), self.client.export_message_store().unwrap());
        self.client = open(Some(&state), &self.clock);
        self.client.import_message_store(&pages).unwrap();
    }

    fn load(&mut self, next: StalledUpload) {
        for piece in 0..next.full.pieces {
            let blob = self.vault.get(&(next.full.media, piece)).map(Vec::as_slice);
            self.client.load_upload_piece(next.message, next.full.media, piece, blob).unwrap();
        }
    }

    fn full(&self, message: MessageId) -> MediaState {
        self.client.attachment_state(message).unwrap().full
    }

    fn failure(&self, message: MessageId) -> Option<MediaFailure> {
        match self.full(message) {
            MediaState::Failed { failure } => Some(failure),
            _ => None,
        }
    }
}

#[test]
fn an_upload_that_ended_the_last_start_waits_for_the_user() {
    let mut phone = Phone::new();
    let first = phone.send(chat(1), 1, &[1; 200_000]);
    let second = phone.send(chat(2), 2, &[2; 1_000]);
    phone.restart();
    assert_eq!(phone.client.stalled_uploads(), [first, second], "a plain restart goes on by itself");
    let next = phone.client.next_stalled_upload().unwrap();
    assert_eq!(next.message, first);
    // The app dies here, its bytes half loaded.
    phone.restart();
    assert_eq!(phone.failure(first), Some(MediaFailure::Interrupted));
    assert_eq!(phone.client.next_stalled_upload().map(|u| u.message), Some(second), "the others go on");
    phone.client.stop_upload(second, MediaFailure::GroupRefused);
    assert_eq!(phone.client.next_stalled_upload(), None);
    phone.restart();
    assert_eq!(phone.failure(first), Some(MediaFailure::Interrupted), "however many starts");

    // The user asks again.
    phone.client.fetch_attachment(first, MediaPart::Full).unwrap();
    let next = phone.client.next_stalled_upload().unwrap();
    assert_eq!(next.message, first);
    phone.load(next);
    assert!(matches!(phone.full(first), MediaState::Uploading { .. }));
    assert!(phone.client.transfers.sources.contains_key(&first));
    // Alive for a minute: from now on a restart is only a restart.
    phone.clock.set(NOW_MS + RESUME_TRUST_MS);
    assert!(block_on(phone.client.upload_step(first)).is_err(), "offline");
    phone.restart();
    assert_eq!((phone.failure(first), phone.client.stalled_uploads()), (None, vec![first]));
}

#[test]
fn only_the_uploads_about_to_run_are_in_memory() {
    let mut phone = Phone::new();
    let big = vec![3; 17 << 20];
    let sent = [phone.send(chat(1), 1, &big), phone.send(chat(1), 2, &big), phone.send(chat(2), 3, &big)];
    let held = |p: &Phone| p.client.transfers.sources.values().map(UploadSource::len).sum::<u64>();
    assert_eq!(held(&phone), 17 << 20);
    phone.restart();
    let next = phone.client.next_stalled_upload().unwrap();
    phone.load(next);
    assert_eq!((next.message, held(&phone)), (sent[0], 17 << 20));
    assert_eq!(phone.client.next_stalled_upload(), None, "no room for a second one");
    phone.client.cancel_attachment(sent[0]).unwrap();
    assert_eq!(phone.client.next_stalled_upload().map(|u| u.message), Some(sent[1]));
}

/// The bytes of a file whose contact has a new key to confirm wait on the
/// disk, not in memory in front of the files of the other chats.
#[test]
fn a_file_held_by_an_unconfirmed_key_keeps_out_no_other() {
    let mut phone = Phone::new();
    let big = vec![3; 17 << 20];
    let (held, other) = (phone.send(chat(1), 1, &big), phone.send(chat(2), 2, &big));
    let approved = |key: [u8; 32]| Some(vec![KeyApproval { contact_id: chat(1).to_text(), key: Some(key) }, KeyApproval { contact_id: chat(2).to_text(), key: Some([2; 32]) }]);
    phone.client.state.ext.key_approvals = approved([9; 32]);
    phone.store();
    assert_eq!(phone.client.ready_uploads().count(), 0);
    let next = phone.client.next_stalled_upload().unwrap();
    assert_eq!(next.message, other);
    phone.load(next);
    assert_eq!(phone.client.ready_uploads().map(|(m, _)| m).collect::<Vec<_>>(), [other]);
    assert_eq!(phone.client.next_stalled_upload(), None);
    phone.client.cancel_attachment(other).unwrap();
    // Confirmed: it goes on, nothing was lost.
    phone.client.state.ext.key_approvals = approved([1; 32]);
    assert_eq!((phone.failure(held), phone.client.next_stalled_upload().map(|u| u.message)), (None, Some(held)));
    assert!(keeps_upload(&CoreError::KeyUnconfirmed { contact: chat(1), key: ContactKeyId::from_bytes([1; 32]) }));
}

#[test]
fn a_lost_or_foreign_copy_gives_the_upload_up_and_the_next_goes_on() {
    let mut phone = Phone::new();
    let sent: Vec<MessageId> = (1..=3).map(|n| phone.send(chat(1), n, &[n as u8; 200_000])).collect();
    phone.restart();
    let next = phone.client.next_stalled_upload().unwrap();
    let other = phone.vault.iter().find(|((m, _), _)| *m != next.full.media).unwrap().1.clone();
    assert_eq!(phone.client.load_upload_piece(next.message, next.full.media, 1, Some(&other)).unwrap_err(), CoreError::NotFound);
    let next = phone.client.next_stalled_upload().unwrap();
    phone.client.load_upload_piece(next.message, next.full.media, 0, Some(&other)).unwrap();
    assert_eq!(phone.failure(sent[0]), Some(MediaFailure::NotSent));
    let next = phone.client.next_stalled_upload().unwrap();
    phone.client.load_upload_piece(next.message, next.full.media, 0, None).unwrap();
    assert_eq!(phone.failure(sent[1]), Some(MediaFailure::NotSent));
    let next = phone.client.next_stalled_upload().unwrap();
    phone.load(next);
    assert!(phone.client.transfers.sources.contains_key(&sent[2]));
    // Objects of the two others are to be deleted.
    assert_eq!(phone.client.media().object_deletes.len(), 2);
}

#[test]
fn our_copy_of_a_file_going_up_is_never_evicted() {
    let mut phone = Phone::new();
    phone.client.state.ext.device_settings.media_cache_mb = 1;
    let ours = phone.send(chat(1), 1, &[1; 900_000]);
    let more = phone.client.cache_part(chat(2), id(2), MediaPart::Full, FileKind::File, &[2; 900_000]);
    assert_eq!(more.unwrap_err(), CoreError::TooLarge);
    assert!(phone.client.media().cache.find(&ours, MediaPart::Full).is_some());
    phone.client.cancel_attachment(ours).unwrap();
    phone.client.cache_part(chat(2), id(2), MediaPart::Full, FileKind::File, &[2; 900_000]).unwrap();
}

#[test]
fn a_stopped_upload_takes_no_place_and_can_be_retried_cancelled_or_deleted() {
    let mut phone = Phone::new();
    let stopped: Vec<MessageId> = (0..MAX_STOPPED_UPLOADS as u64).map(|n| phone.send(chat(1), n, b"x")).collect();
    let running = phone.send(chat(1), 1_000, b"y");
    assert_eq!(phone.client.delete_local(chat(1), &[running]).unwrap_err(), CoreError::NotEditable, "it would still be sent");
    for &m in &stopped {
        phone.client.stop_upload(m, MediaFailure::GroupRefused);
    }
    assert_eq!((phone.client.running_uploads(), phone.client.uploads_to(chat(1))), (1, 1));
    assert_eq!(phone.client.ready_uploads().map(|(m, _)| m).collect::<Vec<_>>(), [running]);

    phone.client.fetch_attachment(stopped[0], MediaPart::Full).unwrap();
    assert_eq!(phone.client.stalled_uploads(), [stopped[0]]);
    phone.client.cancel_attachment(stopped[1]).unwrap();
    assert_eq!(phone.failure(stopped[1]), Some(MediaFailure::Cancelled));
    assert_eq!(phone.client.delete_local(chat(1), &stopped[1..3]).unwrap(), 2);
    assert!(phone.client.attachment_state(stopped[2]).is_err());
    assert_eq!(phone.client.media().object_deletes.len(), 2, "both had objects");

    // Past the bound the oldest is given up, and says so.
    for n in 0..3 {
        let m = phone.send(chat(2), 2_000 + n, b"z");
        phone.client.stop_upload(m, MediaFailure::GroupRefused);
    }
    assert_eq!(phone.client.media().uploads.iter().filter(|u| u.stopped.is_some()).count(), MAX_STOPPED_UPLOADS);
    phone.client.stop_upload(running, MediaFailure::GroupRefused);
    assert_eq!(phone.failure(stopped[3]), Some(MediaFailure::NotSent));
}

#[test]
fn clearing_a_chat_or_cancelling_offline_leaves_the_objects_to_delete() {
    let mut phone = Phone::new();
    let (cleared, cancelled) = (phone.send(chat(1), 1, &[1; 200_000]), phone.send(chat(2), 2, &[2; 200_000]));
    let record = |p: &Phone, m| p.client.media().uploads.iter().find(|u| u.message == m).unwrap().full.clone();
    let wanted = [record(&phone, cleared), record(&phone, cancelled)];
    phone.client.clear_history(chat(1)).unwrap();
    phone.client.cancel_attachment(cancelled).unwrap();
    phone.restart();
    assert_eq!(phone.client.media().object_deletes, wanted);
    // Offline: kept for later, without an error.
    block_on(phone.client.object_deletes_due()).unwrap();
    assert_eq!((phone.client.media().object_deletes.len(), phone.client.media().deleted_chunks), (2, 0));
}

/// Another conversation can hold a message of the same id, chosen by a
/// modified client: deleting that one touches nothing here.
#[test]
fn a_deletion_in_one_chat_leaves_the_files_of_another() {
    for by_moderator in [false, true] {
        let mut phone = Phone::new();
        let file = phone.send(chat(1), 1, &[1; 200_000]);
        let sent = SentUpload { message: file, conversation: Some(chat(1)), expires_ms: NOW_MS + 1_000, records: vec![vec![1]] };
        phone.client.media_mut().sent.push(sent);
        phone.client.store_message(record(chat(2), file, MALLORY, text("same id"))).unwrap();
        if by_moderator {
            phone.client.on_moderator_delete(chat(2), &[file]);
        } else {
            let delete = crate::model::Delete { targets: vec![file] };
            phone.client.on_delete(&chat(2).to_text(), MALLORY, &delete, NOW_MS).unwrap();
        }
        let media = phone.client.media();
        assert!(media.cache.find(&file, MediaPart::Full).is_some(), "our copy (by a moderator: {by_moderator})");
        assert_eq!((media.uploads.len(), media.sent.len(), media.object_deletes.len()), (1, 1, 0));
        assert!(phone.client.transfers.sources.contains_key(&file));
        // Its own deletion does take it.
        phone.client.erased(chat(1), &[file]);
        let media = phone.client.media();
        assert_eq!((media.cache.entries().len(), media.uploads.len(), media.sent.len(), media.object_deletes.len()), (0, 0, 0, 2));
    }
}

#[test]
fn a_file_kept_past_its_life_is_not_sent() {
    let mut phone = Phone::new();
    let message = phone.send(chat(1), 1, b"late");
    let mut upload = upload_of(b"late");
    for replica in upload.manifest().replicas().indices() {
        upload.mark_done(replica, ChunkIndex::new(0));
    }
    phone.client.media_mut().uploads[0].full = upload.encode().to_vec();
    phone.restart();
    assert_eq!(phone.client.next_stalled_upload(), None, "all stored: no bytes needed");
    assert_eq!(phone.client.ready_uploads().count(), 1);
    phone.clock.set(NOW_MS + 168 * 3_600_000);
    block_on(phone.client.upload_step(message)).unwrap();
    assert_eq!(phone.failure(message), Some(MediaFailure::NotSent));
}

#[test]
fn nothing_large_and_no_object_twice_is_fetched_without_a_tap() {
    let mut phone = Phone::new();
    for kind in [NetworkKind::Unmetered, NetworkKind::Metered] {
        phone.client.set_network(NetworkInfo { kind, save_data: false });
        phone.client.state.ext.settings.auto_download = crate::model::AutoDownload::Always;
        phone.client.media_mut().jobs.clear();
        let receive = |phone: &mut Phone, n: u64, manifest: Vec<u8>| {
            let content = StoredContent::Attachment { full: StoredPart { manifest, replica: Some(0) }, thumbnail: None };
            phone.client.store_message(record(chat(1), id(n), MALLORY, content)).unwrap();
            phone.client.schedule_auto(id(n), false).unwrap();
            phone.client.media().jobs.iter().any(|j| j.message == id(n))
        };
        let at = if kind == NetworkKind::Metered { 100 } else { 0 };
        let manifest = |len: u64| upload_of(&vec![1; usize::try_from(len).unwrap()]).manifest().encode().to_vec();
        let voice = manifest(2_700_000);
        assert!(receive(&mut phone, at + 1, voice.clone()));
        assert!(!receive(&mut phone, at + 2, voice), "the same object again");
        assert!(receive(&mut phone, at + 3, manifest(AUTO_MAX_LEN)));
        assert!(!receive(&mut phone, at + 4, manifest(AUTO_MAX_LEN + 1)), "over the limit on {kind:?}");
        // A tap still fetches it.
        phone.client.fetch_attachment(id(at + 4), MediaPart::Full).unwrap();
        assert!(phone.client.media().jobs.iter().any(|j| j.message == id(at + 4)));
    }
}

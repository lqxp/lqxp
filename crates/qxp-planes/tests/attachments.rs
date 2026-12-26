//! Attachments in a conversation against the real Poste, Guichet and
//! PostgreSQL: the composer's send path, what each viewer state shows,
//! automatic downloads by network and privacy profile, the media cache
//! (reload, wipe), and hostile manifests and chunks.
//!
//! Bob's Poste request channel goes through the operator relay of
//! `common::objects`, which records every object read and can serve other
//! bytes in place of a chunk.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use common::objects::ObjectRelay;
use common::{pair_with_config, NativePlatform, Options, Peer, Planes};
use qxp_core::attachment::{
    pack_voice, parse_voice, seal_chunk, strip_metadata, AttachmentTtl, ChunkIndex, ClaimedMime, DeleteSeed, ExpiryHour,
    FileInfo, FileKind, Manifest, MediaInfo, ReplicaCount, ReplicaIndex, Upload,
};
use qxp_core::client::{Client, ClientEvent, PrivacyProfile};
use qxp_core::model::{
    AppContent, ConversationId, Delete, DeviceSettings, MediaBlob, MediaFailure, MediaId, MediaPart, MediaState, MessageId,
    MessageView, NetworkInfo, NetworkKind, OutgoingAttachment, RenderPolicy, SentId, StoredContent, VoiceBitrate,
};
use qxp_core::{proto, CoreError};
use qxp_planes::keys::PosteKeys;
use qxp_wire::op;

const SMALL_TIER: usize = 16_384;
const LARGE_TIER: usize = 61_440;

async fn planes() -> Planes {
    Planes::start(Options { tokens_per_minute: 100_000, ..Options::default() }).await
}

async fn relay(planes: &Planes) -> ObjectRelay {
    let keys = PosteKeys::load(&planes.key_dir, false).unwrap();
    ObjectRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await
}

/// Alice on the Poste, Bob behind the relay with `profile`.
async fn pair(planes: &Planes, relay: &ObjectRelay, profile: PrivacyProfile) -> (Peer, Peer) {
    let mut config = planes.client_config();
    config.poste_rpc_url = relay.url.clone();
    config.privacy_profile = profile;
    pair_with_config(planes, config).await
}

/// A JPEG without metadata, as the composer sends it.
fn photo() -> Vec<u8> {
    strip_metadata(include_bytes!("../../qxp-core/tests/data/media/gps-orient6.jpg")).unwrap()
}

fn preview() -> Vec<u8> {
    strip_metadata(include_bytes!("../../qxp-core/tests/data/media/meta.png")).unwrap()
}

fn noise(len: usize, seed: u8) -> Vec<u8> {
    let mut x = u32::from(seed) | 0x100;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

fn conversation(peer: &Peer) -> ConversationId {
    ConversationId::from_text(&peer.contact).unwrap()
}

fn outgoing(kind: FileKind, mime: &str, name: Option<&str>) -> OutgoingAttachment {
    OutgoingAttachment { kind, mime: mime.into(), name: name.map(Into::into), waveform: None }
}

/// The platform's vault for cache blobs, one per piece.
#[derive(Default)]
struct Vault(HashMap<(MediaId, u32), Vec<u8>>);

impl Vault {
    fn sync(&mut self, client: &mut Client) -> Vec<MediaBlob> {
        let blobs = client.export_media_blobs();
        for blob in &blobs {
            match &blob.bytes {
                Some(bytes) => {
                    self.0.insert((blob.media, blob.piece), bytes.clone());
                }
                None => self.0.retain(|(media, _), _| *media != blob.media),
            }
        }
        blobs
    }

    fn piece(&self, client: &mut Client, media: MediaId, piece: u32) -> Result<Vec<u8>, CoreError> {
        Ok(client.open_media_piece(media, piece, self.0.get(&(media, piece)).map(Vec::as_slice))?.to_vec())
    }

    fn open(&mut self, client: &mut Client, state: &MediaState) -> Vec<u8> {
        self.sync(client);
        let MediaState::Ready { media, pieces, .. } = state else { panic!("not ready: {state:?}") };
        (0..*pieces).flat_map(|i| self.piece(client, *media, i).unwrap()).collect()
    }

    /// Hands the pieces of a part that is `checking` to the core, as the
    /// platform does, and returns the state that follows.
    fn check(&mut self, client: &mut Client, id: MessageId) -> MediaState {
        self.sync(client);
        let MediaState::Checking { media, pieces } = full(client, id) else { panic!("not checking: {:?}", full(client, id)) };
        let blobs: Vec<u8> = (0..pieces).flat_map(|i| self.0[&(media, i)].clone()).collect();
        client.check_media(media, &blobs).unwrap();
        self.sync(client);
        full(client, id)
    }
}

fn full(client: &Client, id: MessageId) -> MediaState {
    client.attachment_state(id).unwrap().full
}

fn thumbnail(client: &Client, id: MessageId) -> Option<MediaState> {
    client.attachment_state(id).unwrap().thumbnail
}

fn ready(state: &MediaState) -> bool {
    matches!(state, MediaState::Ready { .. })
}

/// Uploads until done and deposits the message.
async fn upload_all(peer: &mut Peer) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while peer.client.transfer_step().await.unwrap() {
        assert!(Instant::now() < deadline, "upload too slow");
    }
    peer.client.maintenance().await.unwrap();
}

/// Steps the transfers and reads the feed until `done`, at most `secs`.
async fn run_until(peer: &mut Peer, secs: u64, what: &str, done: impl Fn(&Client) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !done(&peer.client) {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        while matches!(peer.client.transfer_step().await, Ok(true)) {}
        peer.client.maintenance().await.ok();
        if let qxp_core::client::feedconn::FeedStatus::Reconnect = peer.client.sync_feed(&mut peer.feed, 200).await.unwrap() {
            peer.feed = peer.client.connect_feed().await.unwrap();
        }
    }
}

fn gets(relay: &ObjectRelay) -> usize {
    relay.seen().iter().filter(|s| s.op == op::OBJECT_GET).count()
}

fn alarms(client: &mut Client) -> Vec<String> {
    client
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::Alarm { kind } => Some(kind),
            _ => None,
        })
        .collect()
}

/// On mobile data (WifiOnly, the default) Bob gets the preview at once and
/// the photo only on a tap; Alice sees her photo at once, before and after
/// the upload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_mobile_data_the_preview_comes_first_and_the_photo_on_a_tap() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    b.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    // Objects Bob read to join (the invitation's key package).
    let joined = relay.object_tiers().len();
    let (photo, thumb) = (photo(), preview());
    let id = a
        .client
        .send_attachment(conversation(&a), outgoing(FileKind::Image, "image/jpeg", None), photo.clone(), Some(thumb.clone()))
        .unwrap();
    let mut alice_vault = Vault::default();
    let MediaState::Uploading { done: 0, total: 1, media: Some(own) } = full(&a.client, id) else {
        panic!("{:?}", full(&a.client, id))
    };
    alice_vault.sync(&mut a.client);
    assert_eq!(alice_vault.piece(&mut a.client, own, 0).unwrap(), photo);
    upload_all(&mut a).await;
    assert!(ready(&full(&a.client, id)));
    // Our deposits stay pending until their inclusion is proven.
    run_until(&mut a, 60, "the attachment message deposited", |c| c.pending_deposits() == 0).await;

    run_until(&mut b, 60, "preview", |c| {
        c.messages(&conversation_text(c)).iter().any(|m| m.id == id) && thumbnail(c, id).is_some_and(|t| ready(&t))
    })
    .await;
    assert_eq!(full(&b.client, id), MediaState::Remote, "no photo before a tap on mobile data");
    assert_eq!(relay.object_tiers()[joined..], [SMALL_TIER], "only the preview was read");
    let record = b.client.messages(&b.contact).into_iter().find(|m| m.id == id).unwrap();
    let AppContent::Attachment(view) = MessageView::new(&record, None).content else { panic!() };
    assert_eq!((view.kind, view.size, view.has_thumbnail, view.name), (FileKind::Image, photo.len() as u64, true, None));
    let mut bob_vault = Vault::default();
    let preview_state = thumbnail(&b.client, id).unwrap();
    assert!(matches!(&preview_state, MediaState::Ready { render, .. } if render.policy == RenderPolicy::InlineImage));
    assert_eq!(bob_vault.open(&mut b.client, &preview_state), thumb);

    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    assert_eq!(full(&b.client, id), MediaState::Scheduled);
    while b.client.transfer_step().await.unwrap() {}
    let state = bob_vault.check(&mut b.client, id);
    assert!(matches!(&state, MediaState::Ready { render, .. } if render.blob_type == "image/jpeg"), "{state:?}");
    assert_eq!(bob_vault.open(&mut b.client, &state), photo);
    assert_eq!(relay.object_tiers()[joined..], [SMALL_TIER, SMALL_TIER]);
    let events: Vec<_> = b.client.take_events();
    assert!(events.iter().any(|e| matches!(e, qxp_core::model::ClientEvent::Attachment { message } if *message == id)));
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

fn conversation_text(client: &Client) -> String {
    client.contacts()[0].id.clone()
}

/// On Wi-Fi a 3 MB file arrives without a tap, after the random delay;
/// in the Maximum profile nothing at all is read before a tap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_wifi_files_download_alone_and_maximum_reads_nothing_before_a_tap() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    b.client.set_network(NetworkInfo { kind: NetworkKind::Unmetered, save_data: false });
    let joined = relay.object_tiers().len();
    let data = noise(3_000_000, 1);
    let id = a
        .client
        .send_attachment(conversation(&a), outgoing(FileKind::File, "application/pdf", Some("report.pdf")), data.clone(), None)
        .unwrap();
    upload_all(&mut a).await;
    run_until(&mut b, 60, "attachment", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == id)).await;
    let started = Instant::now();
    assert!(matches!(full(&b.client, id), MediaState::Scheduled | MediaState::Downloading { .. } | MediaState::Ready { .. }));
    run_until(&mut b, 120, "automatic download", |c| ready(&full(c, id))).await;
    assert!(started.elapsed() < Duration::from_secs(100));
    let state = full(&b.client, id);
    assert!(matches!(&state, MediaState::Ready { render, .. } if render.policy == RenderPolicy::DownloadOnly));
    assert_eq!(Vault::default().open(&mut b.client, &state), data);
    // 51 segments, Padmé 52 chunks, one replica for one device.
    assert_eq!(relay.object_tiers()[joined..], [LARGE_TIER; 52]);
    b.feed.close().await;

    let relay = self::relay(&planes).await;
    let mut config = planes.client_config();
    config.poste_rpc_url = relay.url.clone();
    config.privacy_profile = PrivacyProfile::Maximum;
    let mut carol = Client::new(config, NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let carol_feed = carol.connect_feed().await.unwrap();
    let link = a.client.create_invite().await.unwrap();
    let contact = carol.accept_invite(&link).await.unwrap();
    let mut c = Peer { client: carol, feed: carol_feed, contact };
    run_until(&mut a, 60, "carol joins", |cl| cl.contacts().len() == 2).await;
    let to_carol = ConversationId::from_text(&a.client.contacts()[1].id).unwrap();
    let id = a
        .client
        .send_attachment(to_carol, outgoing(FileKind::Image, "image/jpeg", None), photo(), Some(preview()))
        .unwrap();
    upload_all(&mut a).await;
    run_until(&mut c, 60, "attachment to carol", |cl| cl.messages(&conversation_text(cl)).iter().any(|m| m.id == id)).await;
    let joined = gets(&relay);
    for _ in 0..5 {
        c.client.maintenance().await.unwrap();
        assert!(!c.client.transfer_step().await.unwrap());
    }
    let state = c.client.attachment_state(id).unwrap();
    assert_eq!((state.full, state.thumbnail), (MediaState::Remote, Some(MediaState::Remote)));
    assert_eq!(gets(&relay), joined, "nothing read before a tap in Maximum");
    c.client.fetch_attachment(id, MediaPart::Thumbnail).unwrap();
    while c.client.transfer_step().await.unwrap() {}
    assert!(ready(&thumbnail(&c.client, id).unwrap()));
    assert_eq!((gets(&relay) - joined, full(&c.client, id)), (1, MediaState::Remote));
    a.feed.close().await;
    c.feed.close().await;
    planes.cleanup().await;
}

/// timing cover applies to the small preview as well as the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_thumbnails_use_the_d52_download_delay() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    b.client.set_network(NetworkInfo { kind: NetworkKind::Unmetered, save_data: false });
    let id = a
        .client
        .send_attachment(conversation(&a), outgoing(FileKind::Image, "image/jpeg", None), photo(), Some(preview()))
        .unwrap();
    upload_all(&mut a).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while !b.client.messages(&conversation_text(&b.client)).iter().any(|m| m.id == id) {
        assert!(Instant::now() < deadline, "the attachment message never arrived");
        if let qxp_core::client::feedconn::FeedStatus::Reconnect = b.client.sync_feed(&mut b.feed, 200).await.unwrap() {
            b.feed = b.client.connect_feed().await.unwrap();
        }
    }
    let arrived = qxp_planes::now_ms();
    let jobs: Vec<_> = b.client.state().ext.media.jobs.iter().filter(|j| j.message == id).collect();
    assert_eq!(jobs.len(), 2, "thumbnail and full file are both automatic on Wi-Fi");
    for job in jobs {
        assert!(job.due_ms > arrived, "{:?} was scheduled without the D-52 delay", job.part);
        assert!(job.due_ms <= arrived + qxp_core::attachment::AUTO_DELAY_CAP_MS, "{:?} exceeded the D-52 cap", job.part);
    }
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Manifests and chunks an honest client never produces: refused, counted,
/// raised, and the conversation goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversize_truncated_lying_and_replayed_attachments_are_refused() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    b.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    let to_bob = conversation(&a);
    let send = |kind, data: Vec<u8>, thumb: Option<Vec<u8>>| (kind, data, thumb);
    for (what, (kind, data, thumb), expected) in [
        ("over 100 MB", send(FileKind::File, vec![0; 100_000_001], None), CoreError::TooLarge),
        ("photo with GPS", send(FileKind::Image, include_bytes!("../../qxp-core/tests/data/media/gps-orient6.jpg").to_vec(), None), CoreError::Invalid),
        ("noise as an image", send(FileKind::Image, noise(1_000, 2), None), CoreError::Invalid),
        ("preview too large", send(FileKind::Image, photo(), Some(vec![0; 15_345])), CoreError::TooLarge),
        ("preview of a file", send(FileKind::File, noise(10, 3), Some(preview())), CoreError::Invalid),
        ("avatar", send(FileKind::Avatar, photo(), None), CoreError::Invalid),
    ] {
        let mime = if kind == FileKind::File { "application/octet-stream" } else { "image/jpeg" };
        assert_eq!(a.client.send_attachment(to_bob, outgoing(kind, mime, None), data, thumb).unwrap_err(), expected, "{what}");
    }
    assert!(a.client.messages(&a.contact).is_empty(), "nothing refused was shown");

    // A manifest cut short: refused whole, counted, never shown.
    let data = noise(100_000, 4);
    let mut upload = Upload::prepare(
        &data,
        FileKind::File,
        ClaimedMime::parse("application/octet-stream").unwrap(),
        None,
        &[1],
        ReplicaCount::new(4).unwrap(),
        ExpiryHour::after(qxp_planes::now_ms(), AttachmentTtl::DEFAULT).unwrap(),
    )
    .unwrap();
    a.client.upload_chunks(&mut upload, &data).await.unwrap();
    let manifest = upload.manifest().encode().to_vec();
    let body = |manifest: Vec<u8>| proto::encode(&proto::AttachmentMsg { manifest, thumbnail: Vec::new(), ..Default::default() });
    a.client.send_content(&a.contact, 5, 1, body(manifest[..manifest.len() - 1].to_vec())).await.unwrap();
    // The sender lies about the first link: chunk 0 authenticates under
    // the key but never matches it.
    let mut lying = manifest.clone();
    lying[40] ^= 1;
    let lie = MessageId::from_bytes(a.client.send_content(&a.contact, 5, 1, body(lying)).await.unwrap());
    // An honest file whose chunk the operator replaces by a chunk of
    // another file, on both reads the 1:1 read limit allows.
    let honest = noise(100_000, 5);
    let replayed = a.client.send_attachment(to_bob, outgoing(FileKind::File, "application/octet-stream", None), honest, None).unwrap();
    upload_all(&mut a).await;
    run_until(&mut b, 60, "the three messages", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == replayed)).await;
    assert_eq!(b.client.diagnostics().drops.malformed, 1);
    let shown = b.client.messages(&b.contact).iter().filter(|m| matches!(m.content, qxp_core::model::StoredContent::Attachment { .. })).count();
    assert_eq!(shown, 2, "the truncated manifest is not shown");

    b.client.fetch_attachment(lie, MediaPart::Full).unwrap();
    while matches!(b.client.transfer_step().await, Ok(true)) {}
    assert_eq!(full(&b.client, lie), MediaState::Failed { failure: MediaFailure::Corrupt });
    assert_eq!(alarms(&mut b.client), ["attachment-corrupt"]);
    assert_eq!(b.client.diagnostics().drops.attachment_chunks_refused, 2);

    let links = upload.links(&data).unwrap();
    let foreign = upload.seal(&data, &links, ReplicaIndex::new(0), qxp_core::attachment::ChunkIndex::new(0)).unwrap().content;
    relay.substitute(2, foreign);
    b.client.fetch_attachment(replayed, MediaPart::Full).unwrap();
    while matches!(b.client.transfer_step().await, Ok(true)) {}
    assert_eq!(full(&b.client, replayed), MediaState::Failed { failure: MediaFailure::Corrupt });
    assert_eq!(b.client.diagnostics().drops.attachment_chunks_refused, 4);
    assert_eq!(alarms(&mut b.client), ["attachment-corrupt"]);
    // Both reads of that chunk are spent: a retry finds it gone.
    b.client.fetch_attachment(replayed, MediaPart::Full).unwrap();
    while matches!(b.client.transfer_step().await, Ok(true)) {}
    assert_eq!(full(&b.client, replayed), MediaState::Failed { failure: MediaFailure::Missing });
    assert_eq!(b.client.diagnostics().drops.attachment_chunks_missing, 1);
    // Nothing of it reached the cache or the vault.
    assert!(b.client.export_media_blobs().is_empty());
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// The cache survives a reload, an upload cut by a reload resumes only
/// with its own bytes, a wipe makes every blob unreadable (the part is
/// fetched again while the Poste keeps it), and deleting the account
/// wipes the cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cache_survives_reloads_and_is_wiped_with_the_account() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    b.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    let data = noise(1_000_000, 6);
    let id = a
        .client
        .send_attachment(conversation(&a), outgoing(FileKind::File, "application/zip", Some("a.zip")), data.clone(), None)
        .unwrap();
    for _ in 0..5 {
        assert!(a.client.transfer_step().await.unwrap());
    }
    let mut alice_vault = Vault::default();
    alice_vault.sync(&mut a.client);
    let blob = a.client.export_state().unwrap();
    let pages = a.client.export_message_store().unwrap();
    a.client.close_connections().await;
    a.client = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&blob)).unwrap();
    a.client.import_message_store(&pages).unwrap();
    assert_eq!(a.client.stalled_uploads(), [id]);
    assert!(matches!(full(&a.client, id), MediaState::Uploading { done: 5, total: 18, media: Some(_) }));
    assert_eq!(a.client.resume_upload(id, noise(1_000_000, 7), None).unwrap_err(), CoreError::AuthFailed);
    assert!(!a.client.transfer_step().await.unwrap(), "nothing to do without the bytes");
    a.client.resume_upload(id, data.clone(), None).unwrap();
    upload_all(&mut a).await;
    let own = full(&a.client, id);
    assert_eq!(alice_vault.open(&mut a.client, &own), data, "our copy opens after the reload");

    run_until(&mut b, 60, "attachment", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == id)).await;
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    while b.client.transfer_step().await.unwrap() {}
    let mut bob_vault = Vault::default();
    let first = full(&b.client, id);
    assert_eq!(bob_vault.open(&mut b.client, &first), data);
    let MediaState::Ready { media: first_media, .. } = first else { panic!() };
    let old_blob = bob_vault.0[&(first_media, 0)].clone();

    b.client.wipe_media_cache();
    let deleted = bob_vault.sync(&mut b.client);
    assert_eq!(deleted, [MediaBlob { media: first_media, piece: 0, bytes: None }]);
    assert_eq!(b.client.open_media_piece(first_media, 0, Some(&old_blob)).unwrap_err(), CoreError::NotFound);
    assert_eq!(full(&b.client, id), MediaState::Remote, "fetched again while the Poste keeps it");
    // The second read the 1:1 limit allows.
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    while b.client.transfer_step().await.unwrap() {}
    let again = full(&b.client, id);
    assert_eq!(bob_vault.open(&mut b.client, &again), data);
    let MediaState::Ready { media: new_media, .. } = again else { panic!() };
    assert_ne!(new_media, first_media);
    // A vault that lost the blob: the entry goes, the file is gone too
    // (both reads spent).
    assert_eq!(b.client.open_media_piece(new_media, 0, None).unwrap_err(), CoreError::NotFound);
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    while matches!(b.client.transfer_step().await, Ok(true)) {}
    assert_eq!(full(&b.client, id), MediaState::Failed { failure: MediaFailure::Missing });

    let device = b.client.device_settings();
    assert_eq!(b.client.set_device_settings(DeviceSettings { media_cache_mb: 127, ..device }), Err(CoreError::Invalid));
    b.client.set_device_settings(DeviceSettings { media_cache_mb: 128, ..device }).unwrap();
    assert_eq!(b.client.device_settings().media_cache_mb, 128);

    let MediaState::Ready { media: own_media, .. } = own else { panic!() };
    a.client.delete_account("alice long password").await.unwrap();
    assert_eq!(alice_vault.sync(&mut a.client), [MediaBlob { media: own_media, piece: 0, bytes: None }]);
    assert_eq!(full(&a.client, id), MediaState::Failed { failure: MediaFailure::Missing });
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// An MP4 as `infer` recognises it (an `ftyp` box, brand `isom`), then
/// noise.
fn video(len: usize, seed: u8) -> Vec<u8> {
    let mut data = noise(len, seed);
    data[..24].copy_from_slice(&[&[0, 0, 0, 24][..], b"ftypisom", &[0, 0, 2, 0], b"isomiso2"].concat());
    data
}

/// Steps Bob's transfers one chunk at a time, syncing the vault after each,
/// until `done`; checks the memory bound on the way.
async fn step_until(peer: &mut Peer, vault: &mut Vault, secs: u64, what: &str, mut done: impl FnMut(&mut Client, &Vault) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        vault.sync(&mut peer.client);
        if done(&mut peer.client, vault) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        match peer.client.transfer_step().await {
            Ok(_) => {}
            Err(e) => panic!("{what}: {e:?}"),
        }
        // One sealed piece: header, a large segment, the tag.
        assert!(peer.client.media_memory_bytes() <= 5 + 59_376 + 16, "{} bytes held", peer.client.media_memory_bytes());
    }
}

fn stream_of(state: &MediaState) -> Option<&qxp_core::model::MediaStream> {
    match state {
        MediaState::Downloading { stream, .. } => stream.as_ref(),
        _ => None,
    }
}

/// A 25 MB video plays before it is downloaded: its first pieces open
/// while most chunks are still on the Poste, a seek inside them reads any
/// piece, a seek past them waits (`NotFound`, never an error state), the
/// memory held stays one piece, and the whole matches byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_25_mb_video_plays_while_it_downloads() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    b.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    let data = video(25_000_000, 9);
    let id = a.client.send_attachment(conversation(&a), outgoing(FileKind::Video, "video/mp4", None), data.clone(), None).unwrap();
    let deadline = Instant::now() + Duration::from_secs(600);
    while a.client.transfer_step().await.unwrap() {
        assert!(Instant::now() < deadline, "upload too slow");
    }
    a.client.maintenance().await.unwrap();
    run_until(&mut b, 120, "the video message", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == id)).await;
    let joined = relay.object_tiers().len();
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    let mut vault = Vault::default();
    let started = Instant::now();
    step_until(&mut b, &mut vault, 600, "the first pieces", |c, _| {
        stream_of(&full(c, id)).is_some_and(|s| s.readable >= 4)
    })
    .await;
    let state = full(&b.client, id);
    let MediaState::Downloading { done, total, stream: Some(stream) } = &state else { panic!("{state:?}") };
    // ⌈25 000 000 / 59 344⌉ = 422 segments, Padmé 432 chunks.
    assert_eq!((*total, stream.pieces, stream.piece_len), (432, 422, 59_344));
    assert!(*done < *total / 10, "playing before the download is done: {done}/{total}");
    assert_eq!(stream.render.policy, RenderPolicy::InlineVideo);
    let piece = |i: u32| &data[i as usize * 59_344..data.len().min((i as usize + 1) * 59_344)];
    for i in [stream.readable - 1, 0, 2, 1] {
        assert_eq!(vault.piece(&mut b.client, stream.media, i).unwrap(), piece(i), "seek to piece {i}");
    }
    let ahead = stream.readable + 1;
    assert_eq!(vault.piece(&mut b.client, stream.media, ahead).unwrap_err(), CoreError::NotFound, "past the download");
    assert!(matches!(full(&b.client, id), MediaState::Downloading { .. }), "a seek past the download fails nothing");
    let first = started.elapsed();
    step_until(&mut b, &mut vault, 900, "the whole video", |c, _| ready(&full(c, id))).await;
    let state = full(&b.client, id);
    assert!(matches!(&state, MediaState::Ready { pieces: 422, render, .. } if render.blob_type == "video/mp4"), "{state:?}");
    assert!(vault.open(&mut b.client, &state) == data, "the video differs");
    assert_eq!(relay.object_tiers()[joined..], [LARGE_TIER; 432]);
    eprintln!("first pieces after {first:?}, whole after {:?}", started.elapsed());
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A sender-side upload of `data` to Bob's device, sent by hand, so the
/// test holds the chunks (to serve one in place of another).
async fn send_raw(a: &mut Peer, data: &[u8], info: FileInfo) -> (Upload, MessageId) {
    let leaves: Vec<u32> = vec![1];
    let expiry = ExpiryHour::after(qxp_planes::now_ms(), AttachmentTtl::DEFAULT).unwrap();
    let mut upload = Upload::prepare_file(data, info, &leaves, ReplicaCount::new(4).unwrap(), expiry).unwrap();
    a.client.upload_chunks(&mut upload, data).await.unwrap();
    let body = proto::encode(&proto::AttachmentMsg { manifest: upload.manifest().encode().to_vec(), thumbnail: Vec::new(), ..Default::default() });
    let id = MessageId::from_bytes(a.client.send_content(&a.contact, 5, 1, body).await.unwrap());
    (upload, id)
}

fn video_info() -> FileInfo {
    FileInfo {
        kind: FileKind::Video,
        mime: ClaimedMime::parse("video/mp4").unwrap(),
        name: None,
        media: Some(MediaInfo::new(FileKind::Video, 4_000, Vec::new()).unwrap()),
    }
}

/// Mid-stream faults: a chunk served out of order, a chunk sealed under
/// the right key from other bytes (what a recipient who leaked the key
/// lets the operator do), a chunk missing, a sender whose first link does
/// not match. Each stops the stream, removes what was written (deleted
/// from the vault once exported) and shows the failure; nothing written
/// before the fault opens afterwards, and nothing after it is ever shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_stops_at_a_bad_chunk_and_keeps_nothing() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    b.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    let data = video(1_000_000, 3);
    let expiry = ExpiryHour::after(qxp_planes::now_ms(), AttachmentTtl::DEFAULT).unwrap();
    let (upload, reordered) = send_raw(&mut a, &data, video_info()).await;
    let (_, withheld) = send_raw(&mut a, &video(1_000_000, 4), video_info()).await;
    let target = video(1_000_000, 6);
    let (target_upload, forged_target) = send_raw(&mut a, &target, video_info()).await;
    let lying_data = video(1_000_000, 5);
    let mut lying = Upload::prepare_file(&lying_data, video_info(), &[1], ReplicaCount::new(4).unwrap(), expiry).unwrap();
    a.client.upload_chunks(&mut lying, &lying_data).await.unwrap();
    let mut manifest = lying.manifest().encode().to_vec();
    manifest[40] ^= 1;
    let body = proto::encode(&proto::AttachmentMsg { manifest, thumbnail: Vec::new(), ..Default::default() });
    let lied = MessageId::from_bytes(a.client.send_content(&a.contact, 5, 1, body).await.unwrap());
    run_until(&mut b, 60, "four videos", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == lied)).await;
    let mut vault = Vault::default();

    // Chunk 4 served where chunk 3 belongs, on both reads the 1:1 limit
    // allows: refused by the STREAM position, after pieces 0-2 were out.
    let links = upload.links(&data).unwrap();
    let chunk4 = upload.seal(&data, &links, ReplicaIndex::new(0), ChunkIndex::new(4)).unwrap().content;
    relay.pass_gets(3);
    relay.substitute(2, chunk4);
    b.client.fetch_attachment(reordered, MediaPart::Full).unwrap();
    let mut seen = None;
    step_until(&mut b, &mut vault, 60, "reordered chunk refused", |c, v| {
        if let Some(s) = stream_of(&full(c, reordered)) {
            if s.readable == 3 && seen.is_none() {
                seen = Some((s.media, v.piece(c, s.media, 2).unwrap()));
            }
        }
        matches!(full(c, reordered), MediaState::Failed { .. })
    })
    .await;
    assert_eq!(full(&b.client, reordered), MediaState::Failed { failure: MediaFailure::Corrupt });
    let (media, piece2) = seen.expect("three pieces were readable before the fault");
    assert_eq!(piece2, &data[2 * 59_344..3 * 59_344]);
    assert_eq!(alarms(&mut b.client), ["attachment-corrupt"]);
    assert_eq!(b.client.diagnostics().drops.attachment_chunks_refused, 2);
    assert!(vault.0.keys().all(|(m, _)| *m != media), "the vault lost every piece");
    assert_eq!(vault.piece(&mut b.client, media, 0).unwrap_err(), CoreError::NotFound);

    // Chunk 3 of other bytes, sealed under the file's own key and position
    // (its tag verifies), served on both reads: refused by its link.
    let other = video(1_000_000, 7);
    let mut other_upload = Upload::prepare_file(&other, video_info(), &[1], ReplicaCount::new(4).unwrap(), expiry).unwrap();
    let other_links = other_upload.take_links().unwrap();
    let manifest = Manifest::decode(&target_upload.manifest().encode()).unwrap();
    let forged = seal_chunk(&manifest, &DeleteSeed::from_bytes([7; 32]), &other, &other_links, ReplicaIndex::new(0), ChunkIndex::new(3))
        .unwrap()
        .content;
    relay.pass_gets(3);
    relay.substitute(2, forged);
    b.client.fetch_attachment(forged_target, MediaPart::Full).unwrap();
    let mut readable = 0;
    step_until(&mut b, &mut vault, 60, "forged chunk refused", |c, _| {
        readable = readable.max(stream_of(&full(c, forged_target)).map_or(0, |s| s.readable));
        matches!(full(c, forged_target), MediaState::Failed { .. })
    })
    .await;
    assert_eq!(full(&b.client, forged_target), MediaState::Failed { failure: MediaFailure::Corrupt });
    assert_eq!(readable, 3, "the three genuine chunks played, the forged one never");
    assert_eq!(alarms(&mut b.client), ["attachment-corrupt"]);
    assert_eq!(b.client.diagnostics().drops.attachment_chunks_refused, 4);
    assert!(vault.0.is_empty());

    // Chunk 5 missing: the Poste answers NotFound.
    relay.pass_gets(5);
    relay.withhold_gets(1);
    b.client.fetch_attachment(withheld, MediaPart::Full).unwrap();
    step_until(&mut b, &mut vault, 60, "missing chunk", |c, _| matches!(full(c, withheld), MediaState::Failed { .. })).await;
    assert_eq!(full(&b.client, withheld), MediaState::Failed { failure: MediaFailure::Missing });
    assert_eq!(b.client.diagnostics().drops.attachment_chunks_missing, 1);
    assert!(vault.0.is_empty());

    // The manifest names another first link: chunk 0 is refused, nothing
    // plays.
    b.client.fetch_attachment(lied, MediaPart::Full).unwrap();
    let mut streamed = false;
    step_until(&mut b, &mut vault, 60, "first link mismatch", |c, _| {
        streamed |= stream_of(&full(c, lied)).is_some();
        matches!(full(c, lied), MediaState::Failed { .. })
    })
    .await;
    assert!(!streamed);
    assert_eq!(b.client.diagnostics().drops.attachment_chunks_refused, 6);
    assert_eq!(full(&b.client, lied), MediaState::Failed { failure: MediaFailure::Corrupt });
    assert_eq!(alarms(&mut b.client), ["attachment-corrupt"]);
    assert!(vault.0.is_empty(), "nothing of it is left in the vault");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// 60 s of CBR Opus frames as the composer's encoder gives them.
fn memo(seconds: u32) -> Vec<u8> {
    let frames = seconds as usize * 50;
    let bytes: Vec<u8> = (0..frames * 40).map(|i| (i % 249) as u8 | 1).collect();
    pack_voice(VoiceBitrate::Kbps16, &bytes, &vec![40; frames]).unwrap()
}

fn voice(waveform: Option<Vec<u8>>) -> OutgoingAttachment {
    OutgoingAttachment { kind: FileKind::Voice, mime: "audio/opus".into(), name: None, waveform }
}

/// A voice memo: Bob sees its duration and waveform before fetching it,
/// then frames of equal size; memos that are not CBR, have no waveform,
/// are truncated or longer than their manifest says are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn voice_memos_arrive_with_their_waveform_and_lying_ones_are_refused() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    b.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    let to_bob = conversation(&a);
    let wave: Vec<u8> = (0..64).map(|i| (i * 4) as u8).collect();
    let good = memo(60);
    // 60 s × 50 frames × 41 bytes + 22: 2 050 bytes a second.
    assert_eq!(good.len(), 123_022);
    let mut vbr = good.clone();
    vbr[22] = 41;
    let ogg = [&b"OggS\0\x02"[..], &[0; 22], b"\x13OpusHead"].concat();
    for (what, data, attachment, expected) in [
        ("no waveform", good.clone(), voice(None), CoreError::Invalid),
        ("empty waveform", good.clone(), voice(Some(Vec::new())), CoreError::Invalid),
        ("waveform of 65", good.clone(), voice(Some(vec![1; 65])), CoreError::Invalid),
        ("frame past CBR", vbr, voice(Some(wave.clone())), CoreError::Invalid),
        ("Ogg Opus", ogg, voice(Some(wave.clone())), CoreError::Invalid),
        ("truncated", good[..good.len() - 1].to_vec(), voice(Some(wave.clone())), CoreError::Invalid),
        ("waveform on a file", good.clone(), OutgoingAttachment { kind: FileKind::File, mime: "audio/opus".into(), name: None, waveform: Some(wave.clone()) }, CoreError::Invalid),
    ] {
        assert_eq!(a.client.send_attachment(to_bob, attachment, data, None).unwrap_err(), expected, "{what}");
    }
    let id = a.client.send_attachment(to_bob, voice(Some(wave.clone())), good.clone(), None).unwrap();
    upload_all(&mut a).await;

    // Crafted by a hostile sender: a memo cut short (hash of the cut
    // bytes) and one shorter than its manifest says.
    let info = |seconds_said: u32| FileInfo {
        kind: FileKind::Voice,
        mime: ClaimedMime::parse("audio/opus").unwrap(),
        name: None,
        media: Some(MediaInfo::new(FileKind::Voice, seconds_said * 1_000, vec![9; 8]).unwrap()),
    };
    let (_, truncated) = send_raw(&mut a, &good[..good.len() - 7], info(60)).await;
    let (_, shorter) = send_raw(&mut a, &memo(5), info(6)).await;
    run_until(&mut b, 60, "three memos", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == shorter)).await;

    let record = b.client.messages(&b.contact).into_iter().find(|m| m.id == id).unwrap();
    let AppContent::Attachment(view) = MessageView::new(&record, None).content else { panic!() };
    assert_eq!((view.kind, view.size, view.duration_ms, view.waveform), (FileKind::Voice, 123_022, Some(60_000), Some(wave)));
    assert_eq!(full(&b.client, id), MediaState::Remote, "nothing fetched on mobile data before a tap");
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    while b.client.transfer_step().await.unwrap() {}
    let mut vault = Vault::default();
    let state = vault.check(&mut b.client, id);
    assert!(matches!(&state, MediaState::Ready { render, .. } if render.policy == RenderPolicy::VoiceMemo), "{state:?}");
    let got = vault.open(&mut b.client, &state);
    assert!(got == good);
    let parsed = parse_voice(&got).unwrap();
    assert_eq!((parsed.frame_count(), parsed.duration_ms()), (3_000, 60_000));
    assert!(parsed.frames().all(|f| f.len() == 40), "every frame the same size");

    let refused = b.client.diagnostics().drops.attachments_refused;
    for bad in [truncated, shorter] {
        b.client.fetch_attachment(bad, MediaPart::Full).unwrap();
        while b.client.transfer_step().await.unwrap() {}
        assert_eq!(vault.check(&mut b.client, bad), MediaState::Failed { failure: MediaFailure::Refused });
    }
    assert!(vault.0.keys().all(|(m, _)| matches!(full(&b.client, id), MediaState::Ready { media, .. } if media == *m)), "refused memos left nothing");
    assert_eq!(b.client.diagnostics().drops.attachments_refused, refused + 1, "the truncated container is counted");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Mallory, another contact of Alice, copies the id of Bob's photo: neither
/// her file nor her delete touches it, on the screen or in the media store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_photo_stays_when_another_contact_copies_its_id() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    a.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    let mut client = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    client.register("mallory", "mallory long password", "Mallory").await.unwrap();
    let feed = client.connect_feed().await.unwrap();
    let contact = client.accept_invite(&a.client.create_invite().await.unwrap()).await.unwrap();
    let mut m = Peer { client, feed, contact };
    run_until(&mut a, 60, "mallory joins", |c| c.contacts().len() == 2).await;

    let copied = SentId::from_bytes([0x5a; 16]);
    let (data, hers) = (photo(), noise(20_000, 9));
    b.client.send_next_under(copied);
    let id = b.client.send_attachment(conversation(&b), outgoing(FileKind::Image, "image/jpeg", None), data.clone(), None).unwrap();
    upload_all(&mut b).await;
    let bobs = a.contact.clone();
    let mallorys = a.client.contacts().iter().map(|c| c.id.clone()).find(|c| *c != bobs).unwrap();
    run_until(&mut a, 60, "the photo", |c| c.messages(&bobs).iter().any(|r| r.id == id)).await;
    a.client.fetch_attachment(id, MediaPart::Full).unwrap();
    while a.client.transfer_step().await.unwrap() {}
    let mut vault = Vault::default();
    vault.check(&mut a.client, id);

    m.client.send_next_under(copied);
    let copy = m.client.send_attachment(conversation(&m), outgoing(FileKind::File, "application/octet-stream", None), hers.clone(), None).unwrap();
    upload_all(&mut m).await;
    run_until(&mut a, 60, "her file", |c| c.messages(&mallorys).iter().any(|r| r.id == copy)).await;
    assert_ne!(copy, id);
    a.client.fetch_attachment(copy, MediaPart::Full).unwrap();
    while a.client.transfer_step().await.unwrap() {}
    vault.sync(&mut a.client);
    for (message, bytes) in [(id, &data), (copy, &hers)] {
        let state = full(&a.client, message);
        assert_eq!(vault.open(&mut a.client, &state), *bytes);
    }

    // She takes hers back, and names his in the same delete.
    m.client.send_app_content(conversation(&m), &AppContent::Delete(Delete { targets: vec![copy, id] })).await.unwrap();
    let _ = m.client.maintenance().await;
    run_until(&mut a, 60, "her delete", |c| c.messages(&mallorys).iter().any(|r| r.content == StoredContent::Deleted)).await;
    let state = full(&a.client, id);
    assert_eq!(vault.open(&mut a.client, &state), data);
    assert!(matches!(a.client.messages(&bobs).iter().find(|r| r.id == id).unwrap().content, StoredContent::Attachment { .. }));
    planes.cleanup().await;
}

/// A deposit refused after the attachment message was sealed: the next
/// step does not seal it again (that would send it twice under a second
/// MLS counter); the queue sends it once the Poste takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_deposit_does_not_send_the_attachment_twice() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    a.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    let id = b
        .client
        .send_attachment(conversation(&b), outgoing(FileKind::File, "application/octet-stream", None), noise(20_000, 8), None)
        .unwrap();
    let before = relay.deposit_ids().len();
    relay.fail_deposits(1);
    for _ in 0..10 {
        // The refusal surfaces from the deposit queue, not here.
        if !b.client.transfer_step().await.unwrap() {
            break;
        }
    }
    assert_eq!(relay.deposit_ids().len(), before + 1, "the deposit was tried and refused");
    assert!(!b.client.transfer_step().await.unwrap(), "no upload left");
    run_until(&mut b, 60, "the deposit sent", |c| c.pending_deposits() == 0).await;
    let ids = relay.deposit_ids()[before..].to_vec();
    assert_eq!(ids.len(), 2, "the refused deposit and its retry");
    assert_eq!(ids[0], ids[1], "one deposit, sent twice; never a second message");
    run_until(&mut a, 60, "the attachment", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == id)).await;
    let copies = a.client.messages(&a.contact).iter().filter(|m| m.id == id).count();
    assert_eq!(copies, 1);
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Bob's client rebuilt from its exported state, as after a page reload.
async fn reload(b: &mut Peer, relay: &ObjectRelay, planes: &Planes) {
    let state = b.client.export_state().unwrap();
    let pages = b.client.export_message_store().unwrap();
    b.client.close_connections().await;
    let mut config = planes.client_config();
    config.poste_rpc_url = relay.url.clone();
    config.privacy_profile = PrivacyProfile::Standard;
    b.client = Client::new(config, NativePlatform::boxed(), Some(&state)).unwrap();
    b.client.import_message_store(&pages).unwrap();
    b.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
}

/// A download cut by the network, then by a reload, goes on at the next
/// chunk: every chunk is read once, so the second read the 1:1 limit allows
/// is still there afterwards (after a wipe the file comes again, a third
/// fetch finds nothing). A voice memo streams without showing anything,
/// stays `checking` across a reload, and is shown once checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_mid_download_goes_on_at_the_next_chunk() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    b.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
    let data = video(1_000_000, 11);
    let id = a.client.send_attachment(conversation(&a), outgoing(FileKind::Video, "video/mp4", None), data.clone(), None).unwrap();
    // 90 s: 4 500 frames × 41 bytes + 22 = 184 522 bytes, 4 chunks.
    let spoken = memo(90);
    let memo_id = a.client.send_attachment(conversation(&a), voice(Some(vec![5; 64])), spoken.clone(), None).unwrap();
    upload_all(&mut a).await;
    run_until(&mut b, 60, "both attachments", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == memo_id)).await;

    let first_get = relay.seen().len();
    relay.cut_after_gets(6);
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    let mut vault = Vault::default();
    let deadline = Instant::now() + Duration::from_secs(60);
    while b.client.transfer_step().await.is_ok() {
        vault.sync(&mut b.client);
        assert!(Instant::now() < deadline, "the cut never came");
    }
    vault.sync(&mut b.client);
    // ⌈1 000 000 / 59 344⌉ = 17 segments, Padmé 18 chunks.
    let MediaState::Downloading { done: 6, total: 18, stream: Some(stream) } = full(&b.client, id) else {
        panic!("{:?}", full(&b.client, id))
    };
    reload(&mut b, &relay, &planes).await;
    let after = full(&b.client, id);
    assert!(matches!(&after, MediaState::Downloading { done: 6, total: 18, stream: Some(s) } if s.media == stream.media && s.readable == 6), "{after:?}");
    assert_eq!(vault.piece(&mut b.client, stream.media, 5).unwrap(), &data[5 * 59_344..6 * 59_344], "pieces from before the reload open");
    relay.restore();
    step_until(&mut b, &mut vault, 120, "the rest of the video", |c, _| ready(&full(c, id))).await;
    let state = full(&b.client, id);
    assert!(vault.open(&mut b.client, &state) == data, "the video differs");
    let read: Vec<[u8; 32]> = relay.seen()[first_get..].iter().filter(|s| s.op == op::OBJECT_GET).map(|s| s.id).collect();
    let mut once = read.clone();
    once.sort_unstable();
    once.dedup();
    assert_eq!((read.len(), once.len()), (18, 18), "every chunk read once, none twice");
    assert_eq!(b.client.diagnostics().drops.attachment_resumes_dropped, 0);

    // The memo: nothing of it opens before the check, not even after a
    // reload with every chunk in.
    b.client.fetch_attachment(memo_id, MediaPart::Full).unwrap();
    step_until(&mut b, &mut vault, 60, "the memo's chunks", |c, _| {
        let state = full(c, memo_id);
        assert!(!matches!(&state, MediaState::Downloading { stream: Some(_), .. }), "a memo never streams: {state:?}");
        matches!(state, MediaState::Checking { .. })
    })
    .await;
    let MediaState::Checking { media, pieces: 4 } = full(&b.client, memo_id) else { panic!("{:?}", full(&b.client, memo_id)) };
    assert_eq!(vault.piece(&mut b.client, media, 0).unwrap_err(), CoreError::NotFound, "unchecked pieces do not open");
    reload(&mut b, &relay, &planes).await;
    assert!(!b.client.transfer_step().await.unwrap(), "nothing left to fetch");
    let state = vault.check(&mut b.client, memo_id);
    assert!(matches!(&state, MediaState::Ready { render, .. } if render.policy == RenderPolicy::VoiceMemo), "{state:?}");
    assert!(vault.open(&mut b.client, &state) == spoken);

    // The second read of each video chunk is left; a third read is not.
    b.client.wipe_media_cache();
    vault.sync(&mut b.client);
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    step_until(&mut b, &mut vault, 120, "the video again", |c, _| ready(&full(c, id))).await;
    let state = full(&b.client, id);
    assert!(vault.open(&mut b.client, &state) == data);
    b.client.wipe_media_cache();
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    while matches!(b.client.transfer_step().await, Ok(true)) {}
    assert_eq!(full(&b.client, id), MediaState::Failed { failure: MediaFailure::Missing });
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;

/// Stops the automatic download, so a fetch is the test's own.
fn metered(peer: &mut Peer) {
    peer.client.set_network(NetworkInfo { kind: NetworkKind::Metered, save_data: false });
}

async fn objects(db: &mut sqlx::PgConnection) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM objects").fetch_one(db).await.unwrap()
}

/// A file stays 7 days, like its message. Bob comes back after five
/// days and gets both; the file is still there on day six; after day seven
/// the server refuses it, and the purge takes it off the disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_lives_seven_days_like_its_message() {
    let planes = planes().await;
    let clock = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (mut a, mut b) = common::pair_with(&planes, NativePlatform::boxed(), NativePlatform::shifted(clock.clone())).await;
    metered(&mut b);
    let data = noise(20_000, 3);
    let id = a.client.send_attachment(conversation(&a), outgoing(FileKind::File, "application/octet-stream", None), data.clone(), None).unwrap();
    upload_all(&mut a).await;
    let mut db = planes.poste_db().await;
    let now_hour = i64::try_from(qxp_planes::now_ms() / HOUR_MS).unwrap();
    let first: i64 = sqlx::query_scalar("SELECT min(expires_hour) FROM objects WHERE reads_left = 2").fetch_one(&mut db).await.unwrap();
    assert!(first >= now_hour + 167, "kept {} hours", first - now_hour);

    // Five days on, the server has purged; Bob reads his feed only now.
    // Day by day, so that the purge clock follows the date.
    for day in 1..=5 {
        planes.poste.hub.purge_at(qxp_planes::now_ms() + day * DAY_MS).await.unwrap();
    }
    run_until(&mut b, 60, "the message", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == id)).await;
    // Day six.
    planes.poste.hub.purge_at(qxp_planes::now_ms() + 6 * DAY_MS).await.unwrap();
    clock.store(6 * DAY_MS, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(full(&b.client, id), MediaState::Remote, "Bob's device still offers it on day six");
    clock.store(0, std::sync::atomic::Ordering::SeqCst);
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    let mut vault = Vault::default();
    step_until(&mut b, &mut vault, 60, "the file", |c, _| ready(&full(c, id))).await;
    let state = full(&b.client, id);
    assert_eq!(vault.open(&mut b.client, &state), data);

    // Past day seven the server refuses the second read although the row
    // is still there, then the purge removes it.
    b.client.wipe_media_cache();
    // After day seven Bob's own device says so without asking.
    clock.store(7 * DAY_MS + 2 * HOUR_MS, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(full(&b.client, id), MediaState::Expired);
    clock.store(0, std::sync::atomic::Ordering::SeqCst);
    sqlx::query("UPDATE objects SET expires_hour = expires_hour - 169 WHERE reads_left = 1").execute(&mut db).await.unwrap();
    let kept = objects(&mut db).await;
    b.client.fetch_attachment(id, MediaPart::Full).unwrap();
    step_until(&mut b, &mut vault, 60, "the refusal", |c, _| matches!(full(c, id), MediaState::Failed { failure: MediaFailure::Missing })).await;
    assert_eq!(objects(&mut db).await, kept, "refused by the date, not because it was gone");
    for later in [7 * DAY_MS, 7 * DAY_MS + 2 * HOUR_MS] {
        planes.poste.hub.purge_at(qxp_planes::now_ms() + later).await.unwrap();
    }
    assert_eq!(objects(&mut db).await, 0, "off the disk");
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// A server at its storage budget refuses new chunks; messages still go,
/// and a waiting upload does not hold back the downloads behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_server_refuses_uploads_but_loses_no_message_and_blocks_no_download() {
    let planes = Planes::start(Options { tokens_per_minute: 100_000, store_max_bytes: 1_000_000, ..Options::default() }).await;
    let (mut a, mut b) = common::pair(&planes).await;
    metered(&mut a);
    let data = noise(40_000, 5);
    let theirs = b.client.send_attachment(conversation(&b), outgoing(FileKind::File, "application/octet-stream", None), data.clone(), None).unwrap();
    upload_all(&mut b).await;
    run_until(&mut a, 60, "Bob's file", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == theirs)).await;

    let ours = a.client.send_attachment(conversation(&a), outgoing(FileKind::File, "application/octet-stream", None), noise(3_000_000, 6), None).unwrap();
    let refused = loop {
        match a.client.transfer_step().await {
            Ok(true) => {}
            other => break other,
        }
    };
    assert_eq!(refused.unwrap_err(), CoreError::Remote(qxp_wire::body::ErrorCode::Quota as u16), "refused clearly");

    a.client.fetch_attachment(theirs, MediaPart::Full).unwrap();
    for _ in 0..20 {
        if ready(&full(&a.client, theirs)) {
            break;
        }
        a.client.transfer_step().await.ok();
    }
    assert!(ready(&full(&a.client, theirs)), "a refused upload holds back a download: {:?}", full(&a.client, theirs));
    assert!(matches!(full(&a.client, ours), MediaState::Uploading { .. }), "kept for later, not dropped");

    let text = a.client.send_text(&a.contact, "still here").await.unwrap();
    run_until(&mut b, 60, "the text", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id.to_text() == text)).await;
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

/// Sends Bob the message of an upload whose manifest says it expires at
/// `hours` (bytes 80..84; no chunk is bound to it).
async fn send_expiring_at(a: &mut Peer, upload: &Upload, hours: u32) -> MessageId {
    let mut manifest = upload.manifest().encode().to_vec();
    manifest[80..84].copy_from_slice(&hours.to_be_bytes());
    let body = proto::encode(&proto::AttachmentMsg { manifest, thumbnail: Vec::new(), ..Default::default() });
    MessageId::from_bytes(a.client.send_content(&a.contact, 5, 1, body).await.unwrap())
}

/// A manifest that expires later than this version gives (a newer client,
/// a sender whose clock is fast) is not "gone": the file is offered, and
/// the server says whether it has it. A sender who lies about it earns
/// one request per tap and nothing else: the answer ends the download.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_claims_a_longer_life_is_asked_of_the_server() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let (mut a, mut b) = pair(&planes, &relay, PrivacyProfile::Standard).await;
    metered(&mut b);
    let file = || FileInfo { kind: FileKind::File, mime: ClaimedMime::parse("application/octet-stream").unwrap(), name: None, media: None };
    let expiry = ExpiryHour::after(qxp_planes::now_ms(), AttachmentTtl::DEFAULT).unwrap();
    let data = noise(20_000, 7);
    let mut upload = Upload::prepare_file(&data, file(), &[1], ReplicaCount::ONE, expiry).unwrap();
    a.client.upload_chunks(&mut upload, &data).await.unwrap();
    let never_put = Upload::prepare_file(&noise(20_000, 8), file(), &[1], ReplicaCount::ONE, expiry).unwrap();
    let there = send_expiring_at(&mut a, &upload, expiry.hours() + 23 * 24).await;
    let lie = send_expiring_at(&mut a, &never_put, u32::MAX).await;
    let past = send_expiring_at(&mut a, &upload, expiry.hours() - 169).await;
    run_until(&mut b, 60, "three files", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == past)).await;

    assert_eq!(full(&b.client, past), MediaState::Expired, "a past date still needs no request");
    assert_eq!(full(&b.client, there), MediaState::Remote, "said gone while the server has it");
    b.client.fetch_attachment(there, MediaPart::Full).unwrap();
    let mut vault = Vault::default();
    step_until(&mut b, &mut vault, 60, "the file", |c, _| ready(&full(c, there))).await;
    let state = full(&b.client, there);
    assert_eq!(vault.open(&mut b.client, &state), data);

    assert_eq!(full(&b.client, lie), MediaState::Remote);
    let before = gets(&relay);
    b.client.fetch_attachment(lie, MediaPart::Full).unwrap();
    step_until(&mut b, &mut vault, 60, "the refusal", |c, _| matches!(full(c, lie), MediaState::Failed { failure: MediaFailure::Missing })).await;
    for _ in 0..20 {
        assert!(!b.client.transfer_step().await.unwrap(), "nothing left to do");
        b.client.maintenance().await.unwrap();
    }
    assert_eq!(gets(&relay) - before, 1, "one request, never asked again alone");

    // Arriving where files come alone, it is fetched like any other.
    b.client.set_network(NetworkInfo { kind: NetworkKind::Unmetered, save_data: false });
    let alone = send_expiring_at(&mut a, &never_put, u32::MAX).await;
    run_until(&mut b, 60, "a fourth file", |c| c.messages(&conversation_text(c)).iter().any(|m| m.id == alone)).await;
    assert!(
        matches!(full(&b.client, alone), MediaState::Scheduled | MediaState::Downloading { .. } | MediaState::Failed { failure: MediaFailure::Missing }),
        "{:?}",
        full(&b.client, alone)
    );
    a.feed.close().await;
    b.feed.close().await;
    planes.cleanup().await;
}

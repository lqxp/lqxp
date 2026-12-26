//! File transfers against the real Poste and PostgreSQL:
//! replicas paid with object tokens, resume after cuts, read limits,
//! the 7-day limit, what a hostile operator can link, tampered and
//! withheld chunks, and the storage and traffic of a 10 MB file.
//!
//! Recipients are devices; the Poste never sees accounts, only Noise
//! connections. A device here is one Poste connection set: the downloading
//! client closes its connection between devices, so each device's reads
//! go over connections of its own, as they would from separate phones.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::objects::ObjectRelay;
use common::{NativePlatform, Options, Planes};
use qxp_core::attachment::{
    ChunkIndex, ClaimedMime, Download, ExpiryHour, AttachmentTtl, FileKind, Manifest, ReplicaCount, ReplicaIndex,
    Upload,
};
use qxp_core::client::rpc::Rpc;
use qxp_core::client::{Client, ClientEvent};
use qxp_core::envelope::seal_object;
use qxp_core::noise::StaticPublic;
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_planes::keys::PosteKeys;
use qxp_wire::body::{ErrorCode, ObjectPut, OBJECT_LARGE_LEN};
use qxp_wire::{op, Plane};
use sqlx::Row;

const HOUR_MS: u64 = 3_600_000;
/// Message tiers of a large and a small object.
const LARGE_TIER: usize = 61_440;
const SMALL_TIER: usize = 16_384;

fn not_found() -> CoreError {
    CoreError::Remote(ErrorCode::NotFound as u16)
}

async fn planes() -> Planes {
    // Enough tokens a minute for hundreds of chunks in one test.
    Planes::start(Options { tokens_per_minute: 100_000, ..Options::default() }).await
}

async fn relay(planes: &Planes) -> ObjectRelay {
    let keys = PosteKeys::load(&planes.key_dir, false).unwrap();
    ObjectRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await
}

async fn client(planes: &Planes, relay: &ObjectRelay, login: &str) -> Client {
    let mut config = planes.client_config();
    config.poste_rpc_url = relay.url.clone();
    let mut c = Client::new(config, NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    c
}

/// The same account on a fresh client from its exported state: a reload.
fn reloaded(planes: &Planes, relay: &ObjectRelay, old: &mut Client) -> Client {
    let blob = old.export_state().unwrap();
    let mut config = planes.client_config();
    config.poste_rpc_url = relay.url.clone();
    Client::new(config, NativePlatform::boxed(), Some(&blob)).unwrap()
}

fn file(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = u32::from(seed) | 0x100;
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x >> 8) as u8);
    }
    out
}

fn prepare(data: &[u8], leaves: &[u32], cap: u8) -> Upload {
    Upload::prepare(
        data,
        FileKind::File,
        ClaimedMime::parse("application/octet-stream").unwrap(),
        None,
        leaves,
        ReplicaCount::new(cap).unwrap(),
        ExpiryHour::after(qxp_planes::now_ms(), AttachmentTtl::DEFAULT).unwrap(),
    )
    .unwrap()
}

/// What a recipient device receives: the manifest, out of an MLS message.
fn received(upload: &Upload) -> Manifest {
    Manifest::decode(&upload.manifest().encode()).unwrap()
}

/// Downloads the whole file as device `leaf` on connections of its own.
async fn download(client: &mut Client, manifest: Manifest, leaf: u32, leaves: &[u32]) -> Vec<u8> {
    client.close_connections().await;
    let replica = Download::replica_of(&manifest, leaf, leaves).unwrap();
    let mut down = Download::new(manifest, replica).unwrap();
    let mut data = Vec::new();
    let mut next = 0;
    while let Some((index, plain)) = client.download_chunk(&mut down).await.unwrap() {
        assert_eq!(index.get(), next, "chunks in order");
        next += 1;
        data.extend_from_slice(&plain);
    }
    client.finish_download(&down, &data).unwrap();
    client.close_connections().await;
    data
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

async fn count(db: &mut sqlx::PgConnection, sql: &'static str) -> i64 {
    sqlx::query(sql).fetch_one(db).await.unwrap().get::<i64, _>(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_poste_keeps_file_chunks_7_days_whatever_their_reads() {
    let planes = planes().await;
    let mut alice = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "a long enough password", "alice").await.unwrap();
    alice.refill_tokens(Context::ObjectPut, qxp_planes::today(), 7).await.unwrap();
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    let mut rpc = Rpc::open(NativePlatform::boxed().as_ref(), &format!("{}/v2/poste/rpc", planes.ws_base), Plane::Poste, &key)
        .await
        .unwrap();
    let mut put = async |ttl_hours: u16, max_reads: u16| {
        let sealed = seal_object(b"chunk").unwrap();
        let token = alice.take_token(Context::ObjectPut).await.unwrap();
        let mut body = vec![0u8; ObjectPut::encoded_len(sealed.reference.class).unwrap()];
        ObjectPut {
            id: &sealed.reference.id,
            class: sealed.reference.class,
            ttl_hours,
            max_reads,
            read_cap_hash: &sealed.read_cap_hash(),
            delete_cap_hash: &sealed.delete_cap_hash(),
            token: &token,
            content: &sealed.content,
        }
        .encode(&mut body)
        .unwrap();
        rpc.call(op::OBJECT_PUT, &body).await.map(|r| r.op)
    };
    let invalid = Err(CoreError::Remote(ErrorCode::Invalid as u16));
    // A chunk of a replica read by 1 024 devices lives as long as a
    // message; nothing lives longer.
    assert_eq!(put(168, 2_048).await, Ok(op::OBJECT_PUT_ACK));
    assert_eq!(put(168, 2_049).await, invalid);
    assert_eq!(put(169, 65).await, invalid);
    assert_eq!(put(169, 64).await, invalid);
    assert_eq!(put(168, 65).await, Ok(op::OBJECT_PUT_ACK));
    assert_eq!(put(168, 64).await, Ok(op::OBJECT_PUT_ACK));
    let mut db = planes.poste_db().await;
    let hours: Vec<i64> = sqlx::query("SELECT expires_hour FROM objects ORDER BY expires_hour")
        .fetch_all(&mut db)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let now_hour = (qxp_planes::now_ms() / HOUR_MS) as i64;
    assert_eq!(hours.len(), 3);
    assert!(hours.iter().all(|&h| h > now_hour + 160 && h <= now_hour + 169), "{hours:?}");
    rpc.close().await;
    planes.cleanup().await;
}

/// A 3 MB file to one device: the upload is cut after 20 chunks and
/// resumed by a reloaded client; the download is cut after 20 chunks and
/// resumed from its record. Every chunk is put once and read once per
/// download; the 1:1 read limit is two, so a third download finds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfers_resume_after_cuts_and_respect_read_limits() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let mut alice = client(&planes, &relay, "alice").await;
    let mut bob = client(&planes, &relay, "bob").await;
    let data = file(3_000_000, 1);
    let mut upload = prepare(&data, &[1], 4);
    let chunks = upload.manifest().chunk_count().get();
    assert_eq!((upload.manifest().replicas().get(), chunks), (1, 52), "51 segments, Padmé 52");

    relay.cut_after_puts(20);
    let err = alice.upload_chunks(&mut upload, &data).await.unwrap_err();
    assert!(matches!(err, CoreError::Network(_) | CoreError::Timeout), "{err:?}");
    assert_eq!(upload.done().count(), 20);
    let saved = upload.encode();
    let mut alice = reloaded(&planes, &relay, &mut alice);
    let mut upload = Upload::decode(&saved).unwrap();
    // Another file cannot continue this upload.
    assert_eq!(alice.upload_chunks(&mut upload, &file(3_000_000, 2)).await.unwrap_err(), CoreError::AuthFailed);
    relay.restore();
    alice.upload_chunks(&mut upload, &data).await.unwrap();
    assert!(upload.is_complete());
    let puts = relay.seen().iter().filter(|s| s.op == op::OBJECT_PUT).count();
    assert_eq!(puts, 52, "each chunk put once");
    let mut db = planes.poste_db().await;
    assert_eq!(count(&mut db, "SELECT count(*) FROM objects WHERE reads_left = 2").await, 52);

    let manifest = received(&upload);
    let mut down = Download::new(manifest, ReplicaIndex::new(0)).unwrap();
    let mut got = Vec::new();
    relay.cut_after_gets(20);
    let err = loop {
        match bob.download_chunk(&mut down).await {
            Ok(Some((_, plain))) => got.extend_from_slice(&plain),
            Ok(None) => panic!("not cut"),
            Err(e) => break e,
        }
    };
    assert!(matches!(err, CoreError::Network(_) | CoreError::Timeout), "{err:?}");
    assert_eq!(down.next_missing(), Some(ChunkIndex::new(20)));
    let saved = down.encode();
    let mut bob = reloaded(&planes, &relay, &mut bob);
    let mut down = Download::decode(&saved).unwrap();
    relay.restore();
    while let Some((_, plain)) = bob.download_chunk(&mut down).await.unwrap() {
        got.extend_from_slice(&plain);
    }
    bob.finish_download(&down, &got).unwrap();
    assert_eq!(got, data);
    assert_eq!(count(&mut db, "SELECT count(*) FROM objects WHERE reads_left = 1").await, 52);

    // The second read (a retry, or another device of the replica) erases
    // every row; a third finds nothing and is counted.
    assert_eq!(download(&mut bob, received(&upload), 1, &[1]).await, data);
    assert_eq!(count(&mut db, "SELECT count(*) FROM objects").await, 0);
    assert_eq!(planes.poste.objects.erased_at_last_read.load(std::sync::atomic::Ordering::Relaxed), 52);
    let mut third = Download::new(received(&upload), ReplicaIndex::new(0)).unwrap();
    assert_eq!(bob.download_chunk(&mut third).await.unwrap_err(), not_found());
    assert_eq!(bob.diagnostics().drops.attachment_chunks_missing, 1);

    // A 10 kB file is one small object.
    let small = file(10_000, 3);
    let mut upload = prepare(&small, &[1], 4);
    alice.upload_chunks(&mut upload, &small).await.unwrap();
    let mut down = Download::new(received(&upload), ReplicaIndex::new(0)).unwrap();
    let (_, plain) = bob.download_chunk(&mut down).await.unwrap().unwrap();
    assert_eq!((plain.as_slice(), down.is_complete()), (small.as_slice(), true));

    // Every object crossed the wire in its tier, both ways.
    let mut tiers: Vec<usize> = relay.seen().iter().map(|s| s.tier).filter(|&t| t > 512).collect();
    tiers.dedup();
    assert_eq!(tiers, [LARGE_TIER, SMALL_TIER]);
    let mut tiers = relay.object_tiers();
    tiers.dedup();
    assert_eq!(tiers, [LARGE_TIER, SMALL_TIER]);
    planes.cleanup().await;
}

/// Pairs of devices that read one object id over their own connections.
fn linked_devices(relay: &ObjectRelay, devices: &[(u32, HashSet<u32>)]) -> usize {
    let mut readers: HashMap<[u8; 32], HashSet<u32>> = HashMap::new();
    for seen in relay.seen().iter().filter(|s| s.op == op::OBJECT_GET) {
        let device = devices.iter().find(|(_, conns)| conns.contains(&seen.conn)).map(|(d, _)| *d).unwrap();
        readers.entry(seen.id).or_default().insert(device);
    }
    readers.values().map(|d| d.len() * (d.len() - 1) / 2).sum()
}

/// Devices download one after the other; the connections each opened are
/// told apart by the relay's counter.
async fn download_by_devices(
    relay: &ObjectRelay,
    client: &mut Client,
    upload: &Upload,
    leaves: &[u32],
    data: &[u8],
    devices: &mut Vec<(u32, HashSet<u32>)>,
) {
    for &leaf in leaves {
        let first = relay.connections();
        assert_eq!(download(client, received(upload), leaf, leaves).await, data);
        let conns: HashSet<u32> = (first..relay.connections()).collect();
        match devices.iter_mut().find(|(d, _)| *d == leaf) {
            Some((_, all)) => all.extend(conns),
            None => devices.push((leaf, conns)),
        }
    }
}

/// A hostile operator logs every object operation of
/// every connection. Three files to a 10-device group with the Maximal cap
/// and one to a 3-device conversation: no object is read by two devices,
/// and the database holds no row that two recipients share. The same run
/// with one replica (the shared derivation that replicas replaced) links
/// every pair, which proves the check sees links.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_operator_cannot_link_recipients_of_different_replicas() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let mut alice = client(&planes, &relay, "alice").await;
    let mut device = client(&planes, &relay, "device").await;
    let group: Vec<u32> = (1..=10).collect();
    let pair: Vec<u32> = vec![1, 2, 3];
    let mut uploads = Vec::new();
    for (seed, leaves) in [(1, &group), (2, &group), (3, &group), (4, &pair)] {
        let data = file(100_000, seed);
        let mut upload = prepare(&data, leaves, ReplicaCount::MAX);
        assert_eq!(usize::from(upload.manifest().replicas().get()), leaves.len());
        alice.upload_chunks(&mut upload, &data).await.unwrap();
        uploads.push((upload, data, leaves.clone()));
    }

    // Uploaded, not read yet: 3 × 10 × 2 + 3 × 2 rows.
    let mut db = planes.poste_db().await;
    assert_eq!(count(&mut db, "SELECT count(*) FROM objects").await, 66);
    assert_eq!(count(&mut db, "SELECT count(*) FROM (SELECT sha256(content) FROM objects GROUP BY 1 HAVING count(*) > 1) d").await, 0);
    assert_eq!(count(&mut db, "SELECT count(*) FROM (SELECT read_cap_hash FROM objects GROUP BY 1 HAVING count(*) > 1) d").await, 0);
    assert_eq!(count(&mut db, "SELECT count(*) FROM (SELECT delete_cap_hash FROM objects GROUP BY 1 HAVING count(*) > 1) d").await, 0);
    // One device per replica: two reads each, nothing else.
    let reads: Vec<(i32, i64)> = sqlx::query("SELECT reads_left, count(*) FROM objects GROUP BY 1")
        .fetch_all(&mut db)
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert_eq!(reads, [(2, 66)]);
    let columns: Vec<String> = sqlx::query(
        "SELECT column_name::text FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'objects' ORDER BY ordinal_position",
    )
    .fetch_all(&mut db)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get(0))
    .collect();
    assert_eq!(
        columns,
        ["id", "class", "content", "read_cap_hash", "delete_cap_hash", "reads_left", "expires_hour", "expires_minute"]
    );
    let now_hour = (qxp_planes::now_ms() / HOUR_MS) as i64;
    assert!(count(&mut db, "SELECT max(expires_hour) FROM objects").await <= now_hour + 169);

    let mut devices = Vec::new();
    for (upload, data, leaves) in &uploads {
        download_by_devices(&relay, &mut device, upload, leaves, data, &mut devices).await;
    }
    assert_eq!(linked_devices(&relay, &devices), 0);
    assert_eq!(count(&mut db, "SELECT count(*) FROM objects WHERE reads_left <> 1").await, 0);

    // Positive control: one shared replica for the ten devices.
    let shared_relay = self::relay(&planes).await;
    let mut carol = client(&planes, &shared_relay, "carol").await;
    let mut device = client(&planes, &shared_relay, "dave").await;
    let data = file(100_000, 5);
    let mut shared = prepare(&data, &group, 1);
    carol.upload_chunks(&mut shared, &data).await.unwrap();
    let mut devices = Vec::new();
    download_by_devices(&shared_relay, &mut device, &shared, &group, &data, &mut devices).await;
    assert_eq!(linked_devices(&shared_relay, &devices), 2 * 45, "every pair of the ten, on both chunks");

    // Nothing outlives 7 days (plus the hour of rounding); day by day, so
    // that the purge clock follows the date.
    let now = qxp_planes::now_ms();
    for hours in [24, 48, 72, 96, 120, 144, 168, 169] {
        planes.poste.hub.purge_at(now + hours * HOUR_MS).await.unwrap();
    }
    assert_eq!(count(&mut db, "SELECT count(*) FROM objects").await, 0);
    planes.cleanup().await;
}

/// The operator serves the chunk of another replica (same position, same
/// file key), alters a chunk, or answers `NotFound`: the client refuses
/// the bytes, counts them, retries once, then raises `attachment-corrupt`;
/// nothing unauthenticated reaches the caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_and_withheld_chunks_are_refused_and_counted() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let mut alice = client(&planes, &relay, "alice").await;
    let mut bob = client(&planes, &relay, "bob").await;
    let data = file(200_000, 7);
    let leaves = [4, 9];
    let mut upload = prepare(&data, &leaves, 4);
    alice.upload_chunks(&mut upload, &data).await.unwrap();
    let mine = Download::replica_of(upload.manifest(), 9, &leaves).unwrap();
    let other = ReplicaIndex::new(1 - mine.get());
    let links = upload.links(&data).unwrap();
    let foreign = upload.seal(&data, &links, other, ChunkIndex::new(0)).unwrap().content;
    assert_eq!(foreign.len(), OBJECT_LARGE_LEN);
    assert_eq!(upload.manifest().chunk_count().get(), 4);

    let mut down = Download::new(received(&upload), mine).unwrap();
    let chunk = |replica, index| upload.seal(&data, &links, replica, ChunkIndex::new(index)).unwrap().content;
    // Another replica's chunk 0, once: refused and counted; the retry (the
    // replica's second read) is genuine and the download goes on.
    relay.substitute(1, foreign);
    let (index, plain) = bob.download_chunk(&mut down).await.unwrap().unwrap();
    assert_eq!((index.get(), plain.as_slice()), (0, &data[..plain.len()]));
    assert_eq!(bob.diagnostics().drops.attachment_chunks_refused, 1);
    // Chunk 1 with one flipped bit, once: the same.
    let mut flipped = chunk(mine, 1);
    flipped[1_000] ^= 0x40;
    relay.substitute(1, flipped);
    assert_eq!(bob.download_chunk(&mut down).await.unwrap().unwrap().0.get(), 1);
    assert_eq!(bob.diagnostics().drops.attachment_chunks_refused, 2);
    assert!(alarms(&mut bob).is_empty());
    // Chunk 2 of the other replica, twice: alarm, error, chunk not marked.
    relay.substitute(2, chunk(other, 2));
    assert_eq!(bob.download_chunk(&mut down).await.unwrap_err(), CoreError::AuthFailed);
    assert_eq!(bob.diagnostics().drops.attachment_chunks_refused, 4);
    assert_eq!(alarms(&mut bob), ["attachment-corrupt"]);
    assert_eq!(down.next_missing(), Some(ChunkIndex::new(2)));

    // Withheld: `NotFound` without the Poste being asked, counted; the
    // chunk comes on the next attempt.
    relay.withhold_gets(1);
    let mut other_down = Download::new(received(&upload), other).unwrap();
    assert_eq!(bob.download_chunk(&mut other_down).await.unwrap_err(), not_found());
    assert_eq!(bob.diagnostics().drops.attachment_chunks_missing, 1);
    let mut got = Vec::new();
    while let Some((_, plain)) = bob.download_chunk(&mut other_down).await.unwrap() {
        got.extend_from_slice(&plain);
    }
    bob.finish_download(&other_down, &got).unwrap();
    assert_eq!(got, data);
    planes.cleanup().await;
}

/// Storage and traffic of a 10 MB file to 1, 4 and 16 devices (Standard
/// cap 4 and Maximal cap 16), measured in the database and on the wire,
/// next: 176 chunks (169 segments, Padmé), 59 392
/// stored and 61 440 sent bytes each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_and_traffic_of_a_10_mb_file() {
    let planes = planes().await;
    let data = file(10_000_000, 9);
    let mut db = planes.poste_db().await;
    println!("devices cap replicas puts | content_B relation_B | upload_up_B | download_down_B_per_device gets");
    for (devices, cap, replicas) in [(1u32, 4u8, 1u8), (4, 4, 4), (16, 4, 4), (16, 16, 11)] {
        let relay = relay(&planes).await;
        let mut alice = client(&planes, &relay, &format!("sender{devices}x{cap}")).await;
        let mut device = client(&planes, &relay, &format!("devices{devices}x{cap}")).await;
        let leaves: Vec<u32> = (1..=devices).collect();
        let before: i64 = sqlx::query("SELECT pg_total_relation_size('objects')").fetch_one(&mut db).await.unwrap().get(0);
        let mut upload = prepare(&data, &leaves, cap);
        assert_eq!((upload.manifest().replicas().get(), upload.manifest().chunk_count().get()), (replicas, 176));
        alice.upload_chunks(&mut upload, &data).await.unwrap();
        alice.close_connections().await;
        let upload_conns: HashSet<u32> = (0..relay.connections()).collect();
        let puts = u64::from(replicas) * 176;
        let content = count(&mut db, "SELECT coalesce(sum(octet_length(content)), 0)::bigint FROM objects").await;
        let relation: i64 = sqlx::query("SELECT pg_total_relation_size('objects')").fetch_one(&mut db).await.unwrap().get(0);
        assert_eq!(content as u64, puts * 59_392);
        let stored = (relation - before) as f64;
        assert!(stored >= content as f64 * 0.98 && stored <= content as f64 * 1.10, "relation grew {stored} B for {content} B");
        let bytes = relay.bytes();
        let upload_up: u64 = upload_conns.iter().map(|c| bytes.get(c).map_or(0, |b| b.0)).sum();
        // Noise adds its tag to each 61 440-byte message: within 1 %.
        assert!((puts * 61_440..=puts * 61_440 * 101 / 100).contains(&upload_up), "{upload_up}");

        let mut down_per_device = Vec::new();
        for &leaf in &leaves {
            let first = relay.connections();
            assert_eq!(download(&mut device, received(&upload), leaf, &leaves).await.len(), data.len());
            let bytes = relay.bytes();
            let down: u64 = (first..relay.connections()).map(|c| bytes.get(&c).map_or(0, |b| b.1)).sum();
            assert!((176 * 61_440..=176 * 61_440 * 101 / 100).contains(&down), "{down}");
            down_per_device.push(down);
        }
        let gets = relay.seen().iter().filter(|s| s.op == op::OBJECT_GET).count();
        assert_eq!(gets, devices as usize * 176);
        println!(
            "{devices} {cap} {replicas} {puts} | {content} {relation_growth} | {upload_up} | {down} {gets}",
            relation_growth = relation - before,
            down = down_per_device[0],
        );
        sqlx::query("DELETE FROM objects").execute(&mut db).await.unwrap();
        sqlx::query("VACUUM FULL objects").execute(&mut db).await.unwrap();
    }
    planes.cleanup().await;
}

/// A client built before this change gives its file 48 hours: the server keeps it
/// that long and a current device reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_from_an_older_client_keeps_its_two_days() {
    let planes = planes().await;
    let relay = relay(&planes).await;
    let mut alice = client(&planes, &relay, "alice").await;
    let mut bob = client(&planes, &relay, "bob").await;
    let data = file(10_000, 9);
    let expiry = ExpiryHour::after(qxp_planes::now_ms(), AttachmentTtl::new(48).unwrap()).unwrap();
    let mime = ClaimedMime::parse("application/octet-stream").unwrap();
    let mut upload = Upload::prepare(&data, FileKind::File, mime, None, &[1], ReplicaCount::ONE, expiry).unwrap();
    alice.upload_chunks(&mut upload, &data).await.unwrap();
    assert_eq!(download(&mut bob, received(&upload), 1, &[1]).await, data);
    let mut db = planes.poste_db().await;
    let now_hour = (qxp_planes::now_ms() / HOUR_MS) as i64;
    assert!(count(&mut db, "SELECT max(expires_hour) FROM objects").await <= now_hour + 49);
    let now = qxp_planes::now_ms();
    for hours in [24, 48, 49] {
        planes.poste.hub.purge_at(now + hours * HOUR_MS).await.unwrap();
    }
    assert_eq!(count(&mut db, "SELECT count(*) FROM objects").await, 0);
    planes.cleanup().await;
}

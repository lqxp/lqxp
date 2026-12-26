//! MLS objects larger than one Poste object, as chunked bundles through
//! the real Poste: the Welcome of a ten-device household and of a 1:1 with
//! five leaves, replicas for several readers, chunks altered or withheld
//! by the server, and the bytes each side pays. Run with `--nocapture` to
//! read the sizes.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{NativePlatform, Options, Planes};
use qxp_core::bundle::{
    self, Audience, BundleError, BundleKind, Carried, ReplicaCount, ReplicaIndex, SealedBundle, CHUNK_LEN,
    MAX_CHUNK_READS, MAX_TTL_HOURS, SEGMENT_LEN,
};
use qxp_core::client::Client;
use qxp_core::envelope::{open_invite_object, seal_object_with};
use qxp_core::household::cert::{member_credential, DeviceConvCert, DeviceRole};
use qxp_core::household::group::{validate_key_package, DeviceGroup, DeviceLeaf, GroupEvent, LeafKey, Roster};
use qxp_core::household::pairing::{Displayer, Invitation, Scanner, Side, Step, INLINE_WELCOME_MAX};
use qxp_core::identity::{credential_identity, DeviceCertificate, ROLE_AUTHORITY, ROLE_ORDINARY};
use qxp_core::mls::Provider;
use qxp_core::model::{ObjectId, ReadCap};
use qxp_core::seams::Poste;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;
use qxp_core::kdf;
use qxp_wire::body::{ObjectPut, OBJECT_CLASS_LARGE, OBJECT_GET_LEN, OBJECT_MAX_LEN};
use qxp_wire::{op, Direction, Flags, MessageBuilder};
use sqlx::Row;

/// Tag the Noise transport adds to every message.
const NOISE_TAG_LEN: usize = 16;

async fn logged_in(planes: &Planes, login: &str, tokens: u32) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    let today = qxp_planes::today();
    c.refill_tokens(Context::ObjectPut, today, tokens).await.unwrap();
    c.refill_tokens(Context::ObjectGet, today, tokens).await.unwrap();
    c
}

fn frame_len(direction: Direction, code: u8, body_len: usize) -> usize {
    let mut b = MessageBuilder::new(direction);
    b.push(code, Flags::NONE, 1, &vec![0u8; body_len]).unwrap();
    b.finish().unwrap().len() + NOISE_TAG_LEN
}

/// Bytes on the Poste request connection (Noise messages, before
/// WebSocket and TLS framing): `(uploaded by the sender, sent by one
/// reader, received by one reader)`.
fn traffic(chunks_put: usize, chunks_read: usize) -> (usize, usize, usize) {
    let put = frame_len(Direction::ClientToServer, op::OBJECT_PUT, ObjectPut::encoded_len(OBJECT_CLASS_LARGE).unwrap());
    let get = frame_len(Direction::ClientToServer, op::OBJECT_GET, OBJECT_GET_LEN);
    let reply = frame_len(Direction::ServerToClient, op::OBJECT, OBJECT_MAX_LEN);
    (chunks_put * put, chunks_read * get, chunks_read * reply)
}

/// `(objects, content bytes, reads left of each)` the Poste holds for the
/// chunks of `bundle`.
async fn stored(planes: &Planes, bundle: &SealedBundle) -> (usize, usize, Vec<i32>) {
    let mut db = planes.poste_db().await;
    let ids: Vec<Vec<u8>> = bundle.chunks.iter().map(|c| c.object_id.as_bytes().to_vec()).collect();
    let rows = sqlx::query("SELECT octet_length(content) AS n, reads_left FROM objects WHERE id = ANY($1) ORDER BY id")
        .bind(&ids)
        .fetch_all(&mut db)
        .await
        .unwrap();
    let bytes = rows.iter().map(|r| r.get::<i32, _>("n") as usize).sum();
    (rows.len(), bytes, rows.iter().map(|r| r.get("reads_left")).collect())
}

fn household_leaf(ik: &IdentityKey, role: u8) -> (Provider, DeviceLeaf) {
    let key = LeafKey::generate().unwrap();
    let cert = DeviceCertificate::issue(ik, kdf::random().unwrap(), key.public(), role, qxp_planes::today(), 1).unwrap();
    (Provider::default(), key.certify(credential_identity(&ik.public(), &cert)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_device_household_welcome_travels_as_chunks() {
    let planes = Planes::start(Options::default()).await;
    let mut phone = logged_in(&planes, "phone", 8).await;
    let mut laptop = logged_in(&planes, "laptop", 8).await;
    let today = qxp_planes::today();

    let ik = IdentityKey::generate().unwrap();
    let roster = Roster::Household { identity_key: ik.public() };
    let (e_provider, e_leaf) = household_leaf(&ik, ROLE_AUTHORITY);
    let mut household = DeviceGroup::create(&e_provider, &e_leaf, roster, kdf::random().unwrap()).unwrap();
    for _ in 0..8 {
        let (provider, leaf) = household_leaf(&ik, ROLE_ORDINARY);
        let bytes = leaf.key_package(&provider).unwrap();
        let kp = validate_key_package(&e_provider, &bytes, roster, &[], today).unwrap().0;
        household.add(&e_provider, &e_leaf, &[kp]).unwrap();
        household.merge_pending(&e_provider).unwrap();
    }

    // The tenth device pairs (O1-O5 are covered through the Poste by
    // household_pairing.rs); O6 and the chunks go through the Poste here.
    let n_key = LeafKey::generate().unwrap();
    let n_pub = n_key.public().to_vec();
    let (displayer, invitation) = Displayer::new(Side::Authority, None, "phone").unwrap();
    let invitation = Invitation::from_qr(&invitation.to_qr().unwrap()).unwrap();
    let (scanner, o1) = Scanner::scan(&invitation, Side::New, Some(&n_pub), "tablet").unwrap();
    let (waiting, o2) = displayer.receive_commit(&o1).unwrap();
    let (n_confirming, o3) = scanner.receive_reveal(&o2).unwrap();
    let e_confirming = waiting.receive_reveal(&o3).unwrap();
    let (pe, pn) = (e_confirming.confirm(), n_confirming.confirm());
    let n_cert = DeviceCertificate::issue(&ik, kdf::random().unwrap(), &n_pub, ROLE_ORDINARY, today, 1).unwrap();
    let (ik_pub, n_cert) = pn.open_grant(&n_pub, &pe.seal_grant(&ik.public(), &n_cert).unwrap()).unwrap();
    let n_provider = Provider::default();
    let n_leaf = n_key.certify(credential_identity(&ik_pub, &n_cert));
    let o5 = pn.seal(Step::KeyPackage, &n_leaf.key_package(&n_provider).unwrap()).unwrap();
    let kp = pe.open_key_package(&e_provider, &ik.public(), &o5).unwrap();
    let (_, welcome) = household.add(&e_provider, &e_leaf, &[kp]).unwrap();
    household.merge_pending(&e_provider).unwrap();
    assert_eq!(household.leaves().len(), 10);
    assert!(welcome.len() > INLINE_WELCOME_MAX);

    let (o6, sealed) = pe.seal_welcome(&welcome, qxp_planes::now_ms()).unwrap();
    let sealed = sealed.expect("a ten-device Welcome is chunked");
    bundle::upload(&mut phone, &sealed).await.unwrap();
    let o6_keys = pe.object(Step::Welcome).unwrap();
    Poste::object_put(&mut phone, &seal_object_with(o6_keys, &o6).unwrap(), 0, 1).await.unwrap();
    let chunks = usize::from(sealed.manifest.chunks.get());
    assert_eq!(stored(&planes, &sealed).await, (chunks, chunks * CHUNK_LEN, vec![2; chunks]));

    let keys = pn.object(Step::Welcome).unwrap();
    let (class, content) = Poste::object_get(&mut laptop, ObjectId::from_bytes(keys.id), ReadCap::from_bytes(keys.read_cap))
        .await
        .unwrap();
    let carried = pn.open_welcome(&open_invite_object(keys, class, &content).unwrap()).unwrap();
    assert!(matches!(carried, Carried::Chunked { .. }));
    let fetched = bundle::receive(&mut laptop, &carried, BundleKind::Welcome, qxp_planes::now_ms()).await.unwrap();
    assert_eq!(&fetched[..], &welcome[..]);
    let mut joined = DeviceGroup::join(&n_provider, &fetched, Roster::Household { identity_key: ik_pub }, today).unwrap();
    let msg = joined.encrypt(&n_provider, &n_leaf, b"tablet joined").unwrap();
    assert!(matches!(
        household.process(&e_provider, &msg, today).unwrap(),
        GroupEvent::Application { data, .. } if data == b"tablet joined"
    ));
    assert_eq!(stored(&planes, &sealed).await.2, vec![1; chunks], "one read spent per chunk");

    let (up, req, down) = traffic(chunks, chunks);
    eprintln!(
        "household k=10 welcome={} chunks={chunks} padding={} stored={} uploaded={up} reader_sent={req} reader_received={down}",
        welcome.len(),
        chunks * SEGMENT_LEN - welcome.len(),
        chunks * CHUNK_LEN,
    );
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_to_one_welcome_with_five_leaves_travels_as_chunks() {
    let planes = Planes::start(Options::default()).await;
    let mut alice = logged_in(&planes, "alice", 8).await;
    let mut tablet = logged_in(&planes, "tablet", 8).await;
    let today = qxp_planes::today();

    let group_id: [u8; 32] = kdf::random().unwrap();
    let device = |ck: &IdentityKey, role| {
        let key = LeafKey::generate().unwrap();
        let cert = DeviceConvCert::issue(ck, group_id, key.public(), role, today).unwrap();
        (Provider::default(), key.certify(member_credential(&ck.public(), &cert)))
    };
    let (ck_a, ck_b) = (IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap());
    let (a1_provider, a1) = device(&ck_a, DeviceRole::Authority);
    let (b1_provider, b1) = device(&ck_b, DeviceRole::Authority);
    let mut g_a1 = DeviceGroup::create(&a1_provider, &a1, Roster::OneToOne, group_id).unwrap();
    let kp = validate_key_package(&a1_provider, &b1.key_package(&b1_provider).unwrap(), Roster::OneToOne, &group_id, today)
        .unwrap()
        .0;
    let (_, welcome) = g_a1.add(&a1_provider, &a1, &[kp]).unwrap();
    g_a1.merge_pending(&a1_provider).unwrap();
    let mut g_b1 = DeviceGroup::join(&b1_provider, &welcome, Roster::OneToOne, today).unwrap();

    // Alice's devices 2-4 by reference; the last Welcome is for five leaves.
    let mut sizes = Vec::new();
    let mut last = None;
    for _ in 0..3 {
        let (provider, leaf) = device(&ck_a, DeviceRole::Ordinary);
        let bytes = leaf.key_package(&provider).unwrap();
        let kp = validate_key_package(&a1_provider, &bytes, Roster::OneToOne, &group_id, today).unwrap().0;
        let proposal = g_a1.propose_add(&a1_provider, &a1, &kp).unwrap();
        let (commit, welcome) = g_a1.commit_proposals(&a1_provider, &a1).unwrap();
        g_b1.process(&b1_provider, &proposal, today).unwrap();
        g_b1.process(&b1_provider, &commit, today).unwrap();
        g_a1.merge_pending(&a1_provider).unwrap();
        let welcome = welcome.unwrap();
        sizes.push((g_a1.leaves().len(), welcome.len()));
        last = Some((provider, leaf, welcome));
    }
    let (a4_provider, a4, welcome) = last.unwrap();
    assert_eq!(g_a1.leaves().len(), 5);
    assert!(welcome.len() > INLINE_WELCOME_MAX, "{sizes:?}");

    let audience = Audience { recipients: 1, max_replicas: ReplicaCount::STANDARD_MAX, ttl_hours: MAX_TTL_HOURS };
    let sealed = bundle::seal(BundleKind::Welcome, &welcome, audience, qxp_planes::now_ms()).unwrap();
    bundle::upload(&mut alice, &sealed).await.unwrap();
    let carried = Carried::decode(&sealed.carried(ReplicaIndex::new(0)).unwrap().encode()).unwrap();
    let fetched = bundle::receive(&mut tablet, &carried, BundleKind::Welcome, qxp_planes::now_ms()).await.unwrap();
    let mut g_a4 = DeviceGroup::join(&a4_provider, &fetched, Roster::OneToOne, today).unwrap();
    let msg = g_a4.encrypt(&a4_provider, &a4, b"from the tablet").unwrap();
    assert!(matches!(
        g_b1.process(&b1_provider, &msg, today).unwrap(),
        GroupEvent::Application { data, .. } if data == b"from the tablet"
    ));

    let chunks = usize::from(sealed.manifest.chunks.get());
    let (up, req, down) = traffic(chunks, chunks);
    eprintln!(
        "1:1 welcome sizes (leaves, bytes)={sizes:?} chunks={chunks} stored={} uploaded={up} reader_sent={req} reader_received={down}",
        chunks * CHUNK_LEN
    );
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicas_spread_readers_and_limit_reads() {
    let planes = Planes::start(Options::default()).await;
    let mut committer = logged_in(&planes, "committer", 16).await;
    let mut reader = logged_in(&planes, "reader", 32).await;

    // A commit of three chunks for six other members: 4 replicas (Standard)
    // of 2, 2, 1 and 1 members, so 4, 4, 2 and 2 reads.
    let content: Vec<u8> = (0..2 * SEGMENT_LEN + 1).map(|i| (i % 253) as u8).collect();
    let audience = Audience { recipients: 6, max_replicas: ReplicaCount::STANDARD_MAX, ttl_hours: 168 };
    let sealed = bundle::seal(BundleKind::Commit, &content, audience, qxp_planes::now_ms()).unwrap();
    assert_eq!((sealed.manifest.replicas.get(), sealed.manifest.chunks.get()), (4, 3));
    bundle::upload(&mut committer, &sealed).await.unwrap();
    let (objects, bytes, _) = stored(&planes, &sealed).await;
    assert_eq!((objects, bytes), (12, 12 * CHUNK_LEN));
    let mut db = planes.poste_db().await;
    for chunk in &sealed.chunks {
        let left: i32 = sqlx::query("SELECT reads_left FROM objects WHERE id = $1")
            .bind(&chunk.object_id.as_bytes()[..])
            .fetch_one(&mut db)
            .await
            .unwrap()
            .get("reads_left");
        assert_eq!(left, [4, 4, 2, 2][usize::from(chunk.replica.get())]);
    }

    // Every member computes the same replica from the leaf indices.
    let leaves = [1, 2, 3, 4, 5, 6];
    let assignment = sealed.manifest.assign_replicas(&leaves).unwrap();
    let now = qxp_planes::now_ms();
    for (_, replica) in &assignment {
        let got = bundle::download(&mut reader, &sealed.manifest, BundleKind::Commit, *replica, now).await.unwrap();
        assert_eq!(&got[..], &content[..]);
    }
    // Replicas 2 and 3 have one member each: after its retry they are gone.
    for r in 2..4 {
        bundle::download(&mut reader, &sealed.manifest, BundleKind::Commit, ReplicaIndex::new(r), now).await.unwrap();
    }
    for r in 2..4 {
        assert_eq!(
            bundle::download(&mut reader, &sealed.manifest, BundleKind::Commit, ReplicaIndex::new(r), now).await.err(),
            Some(BundleError::Missing)
        );
    }
    planes.cleanup().await;
}

/// A single replica read by 32 members asks the most reads a chunk may
/// ask (64) and still lives the full 168 hours; one member more cannot be
/// sealed into one replica, so no chunk ever asks the Poste for more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_replica_keeps_its_chunks_the_whole_retention() {
    let planes = Planes::start(Options::default()).await;
    let mut committer = logged_in(&planes, "committer", 4).await;
    let content = vec![7u8; 100];
    let now = qxp_planes::now_ms();
    let full = Audience { recipients: 32, max_replicas: ReplicaCount::ONE, ttl_hours: MAX_TTL_HOURS };
    let sealed = bundle::seal(BundleKind::Commit, &content, full, now).unwrap();
    bundle::upload(&mut committer, &sealed).await.unwrap();
    assert_eq!(stored(&planes, &sealed).await.2, vec![i32::from(MAX_CHUNK_READS)]);
    let mut db = planes.poste_db().await;
    let hour: i64 = sqlx::query("SELECT expires_hour FROM objects WHERE id = $1")
        .bind(&sealed.chunks[0].object_id.as_bytes()[..])
        .fetch_one(&mut db)
        .await
        .unwrap()
        .get(0);
    assert!(hour >= (now / 3_600_000) as i64 + i64::from(MAX_TTL_HOURS), "{hour}");

    let over = Audience { recipients: 33, ..full };
    assert_eq!(bundle::seal(BundleKind::Commit, &content, over, now).err(), Some(BundleError::TooManyRecipients));
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunks_altered_swapped_or_withheld_by_the_poste_are_refused() {
    let planes = Planes::start(Options::default()).await;
    let mut sender = logged_in(&planes, "sender", 24).await;
    let mut reader = logged_in(&planes, "reader", 24).await;
    let content: Vec<u8> = (0..2 * SEGMENT_LEN + 1).map(|i| (i % 249) as u8).collect();
    let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: 1 };
    let mut bundles = Vec::new();
    for _ in 0..5 {
        let sealed = bundle::seal(BundleKind::Welcome, &content, audience, qxp_planes::now_ms()).unwrap();
        bundle::upload(&mut sender, &sealed).await.unwrap();
        bundles.push(sealed);
    }
    let mut db = planes.poste_db().await;
    let id = |b: &SealedBundle, i: usize| b.chunks[i].object_id.as_bytes().to_vec();
    let set = |id: Vec<u8>, content: Vec<u8>| {
        sqlx::query("UPDATE objects SET content = $2 WHERE id = $1").bind(id).bind(content)
    };
    let r0 = ReplicaIndex::new(0);
    let now = qxp_planes::now_ms();

    let mut flipped = bundles[0].chunks[1].content.clone();
    flipped[CHUNK_LEN / 2] ^= 0x80;
    set(id(&bundles[0], 1), flipped).execute(&mut db).await.unwrap();
    assert_eq!(
        bundle::download(&mut reader, &bundles[0].manifest, BundleKind::Welcome, r0, now).await.err(),
        Some(BundleError::ChunkAuth)
    );

    set(id(&bundles[1], 0), bundles[1].chunks[1].content.clone()).execute(&mut db).await.unwrap();
    set(id(&bundles[1], 1), bundles[1].chunks[0].content.clone()).execute(&mut db).await.unwrap();
    assert_eq!(
        bundle::download(&mut reader, &bundles[1].manifest, BundleKind::Welcome, r0, now).await.err(),
        Some(BundleError::ChunkAuth)
    );

    sqlx::query("DELETE FROM objects WHERE id = $1").bind(id(&bundles[2], 2)).execute(&mut db).await.unwrap();
    assert_eq!(
        bundle::download(&mut reader, &bundles[2].manifest, BundleKind::Welcome, r0, now).await.err(),
        Some(BundleError::Missing)
    );

    // The same position from another bundle of the same length.
    set(id(&bundles[3], 2), bundles[4].chunks[2].content.clone()).execute(&mut db).await.unwrap();
    assert_eq!(
        bundle::download(&mut reader, &bundles[3].manifest, BundleKind::Welcome, r0, now).await.err(),
        Some(BundleError::ChunkAuth)
    );

    // An expired manifest is refused before any read is spent.
    let after = u64::from(bundles[4].manifest.expiry.hours()) * 3_600_000 + 1;
    assert_eq!(
        bundle::download(&mut reader, &bundles[4].manifest, BundleKind::Welcome, r0, after).await.err(),
        Some(BundleError::Expired)
    );
    assert_eq!(
        bundle::download(&mut reader, &bundles[4].manifest, BundleKind::Commit, r0, now).await.err(),
        Some(BundleError::WrongKind)
    );
    assert_eq!(stored(&planes, &bundles[4]).await.2, vec![2, 2, 2]);
    // One recipient: one read and one retry, then the Poste erases it.
    for _ in 0..2 {
        let got = bundle::download(&mut reader, &bundles[4].manifest, BundleKind::Welcome, r0, now).await.unwrap();
        assert_eq!(&got[..], &content[..]);
    }
    assert_eq!(stored(&planes, &bundles[4]).await.0, 0);
    planes.cleanup().await;
}

#[test]
fn chunk_limits_match_the_poste() {
    use qxp_planes::poste::rpc;
    // Every bundle chunk may live as long as the feed item pointing at it.
    assert_eq!(MAX_TTL_HOURS, rpc::MAX_TTL_HOURS);
    const { assert!(MAX_CHUNK_READS < rpc::MAX_READS) };
}

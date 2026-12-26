use chacha20poly1305::aead::Aead;

use super::*;

const NOW_MS: u64 = 1_793_000_000_000;

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn audience(recipients: u32, max: ReplicaCount) -> Audience {
    Audience { recipients, max_replicas: max, ttl_hours: 168 }
}

fn fixed(content: &[u8], recipients: u32) -> SealedBundle {
    seal_with(
        BundleKey::from_bytes([0x21; 32]),
        DeleteSeed::from_bytes([0x43; 32]),
        BundleKind::Welcome,
        content,
        audience(recipients, ReplicaCount::STANDARD_MAX),
        NOW_MS,
    )
    .unwrap()
}

fn replica_chunks(bundle: &SealedBundle, replica: u8) -> Vec<(u8, &[u8])> {
    bundle
        .chunks
        .iter()
        .filter(|c| c.replica.get() == replica)
        .map(|c| (CHUNK_CLASS, c.content.as_slice()))
        .collect()
}

#[test]
fn stream_nonce_is_prefix_counter_and_last_flag() {
    // Pins the StreamBE32 layout against plain ChaCha20-Poly1305 calls.
    let content = pattern(139_000);
    let bundle = fixed(&content, 2);
    let chunks = ChunkCount::for_len(content.len()).unwrap();
    assert_eq!((chunks.get(), bundle.manifest.replicas.get(), bundle.chunks.len()), (3, 2, 6));
    for chunk in &bundle.chunks {
        let (r, i) = (chunk.replica, chunk.index);
        let key = keys::replica_key(&bundle.manifest.key, r).unwrap();
        let mut nonce = [0u8; 12];
        nonce[..7].copy_from_slice(&keys::replica_nonce(&bundle.manifest.key, r).unwrap());
        nonce[7..11].copy_from_slice(&u32::from(i).to_be_bytes());
        nonce[11] = u8::from(i == chunks.last());
        let mut plain = vec![0u8; SEGMENT_LEN];
        fill_segment(&content, i, &mut plain);
        let aad = chunk_aad(BundleKind::Welcome, r, chunks, i);
        let expected = ChaCha20Poly1305::new(key.as_ref().into())
            .encrypt(&nonce.into(), Payload { msg: &plain, aad: &aad })
            .unwrap();
        assert_eq!(chunk.content, expected, "replica {r:?} chunk {i}");
        assert_eq!(chunk.content.len(), CHUNK_LEN);
    }
}

#[test]
fn known_answer() {
    let bundle = fixed(&pattern(139_000), 2);
    let digests: Vec<String> = bundle.chunks.iter().map(|c| hex::encode(&crate::kdf::sha256(&[&c.content])[..8])).collect();
    let ids: Vec<String> = bundle.chunks.iter().map(|c| hex::encode(&c.object_id.as_bytes()[..8])).collect();
    assert_eq!(digests, KAT_CHUNK_SHA256);
    assert_eq!(ids, KAT_OBJECT_IDS);
    assert_eq!(hex::encode(bundle.chunks[0].read_cap_hash), KAT_READ_CAP_HASH_0);
    assert_eq!(hex::encode(bundle.chunks[0].delete_cap_hash), KAT_DELETE_CAP_HASH_0);
    assert_eq!(hex::encode(bundle.manifest.encode()), KAT_MANIFEST);
}

const KAT_CHUNK_SHA256: [&str; 6] = ["987aad440ed637d8", "100d6659d1bd94b3", "5d77006fadf66404", "f15428688e9e71f9", "2c8b14e0b9ccdba6", "404735ed0b9655c4"];
const KAT_OBJECT_IDS: [&str; 6] = ["7db34e49624a6229", "b91761b6b7d9d56a", "38424c440524b178", "e86afaa5aa39767a", "966be5ffc0393357", "bf30bdac598adcfa"];
const KAT_READ_CAP_HASH_0: &str = "9224c54acd8535c41c7764abb241b8da2ece34ea39c0a2cafce4b21ad20694d3";
const KAT_DELETE_CAP_HASH_0: &str = "89841db6cfcf9df467e50d01b3f1b1dec230cc6765853acf4018fbffc5cfa068";
const KAT_MANIFEST: &str = concat!(
    "010202000300021ef800079a30",
    "2121212121212121212121212121212121212121212121212121212121212121",
    "7a03d97ff4ae84e86c463c7756ff340f3c0ba449c9c696cc6e64a2bc5427b0bc"
);

#[test]
fn round_trip_at_segment_boundaries() {
    for len in [1, SEGMENT_LEN - 1, SEGMENT_LEN, SEGMENT_LEN + 1, 5 * SEGMENT_LEN, 9 * SEGMENT_LEN + 7] {
        let content = pattern(len);
        let bundle = seal(BundleKind::Commit, &content, audience(1, ReplicaCount::ONE), NOW_MS).unwrap();
        let chunks = bundle.manifest.chunks.get();
        assert_eq!(u32::from(chunks), padme(len.div_ceil(SEGMENT_LEN) as u32), "len {len}");
        let opened = open(&bundle.manifest, BundleKind::Commit, ReplicaIndex::new(0), &replica_chunks(&bundle, 0), NOW_MS).unwrap();
        assert_eq!(&opened[..], &content[..], "len {len}");
    }
}

#[test]
fn padding_chunks_are_carried_and_checked() {
    // 9 segments round up to 10 chunks: the last one is all padding.
    let content = pattern(9 * SEGMENT_LEN);
    let bundle = seal(BundleKind::RatchetTree, &content, audience(1, ReplicaCount::ONE), NOW_MS).unwrap();
    assert_eq!(bundle.manifest.chunks.get(), 10);
    let last = open_chunk(&bundle.manifest, ReplicaIndex::new(0), 9, CHUNK_CLASS, &bundle.chunks[9].content).unwrap();
    assert!(last.is_empty());
}

#[test]
fn replicas_share_no_id_and_no_ciphertext() {
    let content = pattern(70_000);
    let bundle = seal(BundleKind::Commit, &content, audience(9, ReplicaCount::STANDARD_MAX), NOW_MS).unwrap();
    assert_eq!(bundle.manifest.replicas.get(), 4);
    let mut ids: Vec<_> = bundle.chunks.iter().map(|c| c.object_id).collect();
    ids.sort_unstable_by_key(|id| *id.as_bytes());
    ids.dedup();
    assert_eq!(ids.len(), bundle.chunks.len());
    for r in 1..4u8 {
        assert_ne!(replica_chunks(&bundle, 0), replica_chunks(&bundle, r));
        let opened = open(&bundle.manifest, BundleKind::Commit, ReplicaIndex::new(r), &replica_chunks(&bundle, r), NOW_MS).unwrap();
        assert_eq!(&opened[..], &content[..]);
    }
    // 9 recipients over 4 replicas: 3, 2, 2, 2 members -> 8, 4, 4, 4 reads.
    let reads: Vec<u16> = (0..4).map(|r| bundle.chunks.iter().find(|c| c.replica.get() == r).unwrap().max_reads).collect();
    assert_eq!(reads, [8, 4, 4, 4]);
}

#[test]
fn replica_count_and_read_limits() {
    let one = ChunkCount::for_len(1).unwrap();
    let max = ChunkCount::for_len(MAX_BUNDLE_LEN).unwrap();
    assert_eq!(max.get(), 2_048);
    assert_eq!(ReplicaCount::for_recipients(0, one, ReplicaCount::STANDARD_MAX).get(), 1);
    assert_eq!(ReplicaCount::for_recipients(3, one, ReplicaCount::STANDARD_MAX).get(), 3);
    assert_eq!(ReplicaCount::for_recipients(1_000, one, ReplicaCount::MAXIMAL_MAX).get(), 16);
    assert_eq!(ReplicaCount::for_recipients(1_000, max, ReplicaCount::MAXIMAL_MAX).get(), 1);
    assert_eq!(reads_per_chunk(1), 2);
    assert_eq!(reads_per_chunk(3), 8);
    assert_eq!(reads_per_chunk(32), 64);
    // 4 replicas hold 128 recipients at 64 reads each; one more is refused.
    let content = pattern(10);
    assert!(seal(BundleKind::Commit, &content, audience(128, ReplicaCount::STANDARD_MAX), NOW_MS).is_ok());
    assert_eq!(
        seal(BundleKind::Commit, &content, audience(129, ReplicaCount::STANDARD_MAX), NOW_MS).err(),
        Some(BundleError::TooManyRecipients)
    );
    assert_eq!(seal(BundleKind::Commit, &[], audience(1, ReplicaCount::ONE), NOW_MS).err(), Some(BundleError::Malformed));
    assert_eq!(
        seal(BundleKind::Commit, &content, Audience { ttl_hours: 0, ..audience(1, ReplicaCount::ONE) }, NOW_MS).err(),
        Some(BundleError::BadExpiry)
    );
}

#[test]
fn replica_assignment_known_answer() {
    let bundle = fixed(&pattern(10), 1);
    let got = assign_replicas(&bundle.manifest.key, ReplicaCount::new(3).unwrap(), &[0, 1, 2, 3, 5, 8, 13]).unwrap();
    let got: Vec<(u32, u8)> = got.into_iter().map(|(leaf, r)| (leaf, r.get())).collect();
    assert_eq!(got, KAT_ASSIGNMENT);
    let mut per_replica = [0u32; 3];
    for (_, r) in &got {
        per_replica[usize::from(*r)] += 1;
    }
    assert_eq!(per_replica, [3, 2, 2]);
    assert_eq!(assign_replicas(&bundle.manifest.key, ReplicaCount::ONE, &[4, 7, 4]), Err(BundleError::Malformed));
}

const KAT_ASSIGNMENT: [(u32, u8); 7] = [(1, 0), (2, 1), (5, 2), (3, 0), (13, 1), (0, 2), (8, 0)];

#[test]
fn tampered_reordered_and_missing_chunks_are_refused() {
    let content = pattern(3 * SEGMENT_LEN + 5);
    let bundle = seal(BundleKind::Welcome, &content, audience(2, ReplicaCount::STANDARD_MAX), NOW_MS).unwrap();
    let m = &bundle.manifest;
    let r0 = ReplicaIndex::new(0);
    let good = replica_chunks(&bundle, 0);
    assert_eq!(good.len(), 4);

    let mut flipped = good[1].1.to_vec();
    flipped[100] ^= 1;
    let mut chunks = good.clone();
    chunks[1] = (CHUNK_CLASS, &flipped);
    assert_eq!(open(m, BundleKind::Welcome, r0, &chunks, NOW_MS).err(), Some(BundleError::ChunkAuth));

    let mut swapped = good.clone();
    swapped.swap(0, 1);
    assert_eq!(open(m, BundleKind::Welcome, r0, &swapped, NOW_MS).err(), Some(BundleError::ChunkAuth));

    // The same chunk position from the other replica.
    let mut mixed = good.clone();
    mixed[2] = replica_chunks(&bundle, 1)[2];
    assert_eq!(open(m, BundleKind::Welcome, r0, &mixed, NOW_MS).err(), Some(BundleError::ChunkAuth));

    assert_eq!(open(m, BundleKind::Welcome, r0, &good[..3], NOW_MS).err(), Some(BundleError::ChunkCountMismatch));
    let mut longer = good.clone();
    longer.push(good[3]);
    assert_eq!(open(m, BundleKind::Welcome, r0, &longer, NOW_MS).err(), Some(BundleError::ChunkCountMismatch));

    let short = &good[0].1[..CHUNK_LEN - 1];
    let mut chunks = good.clone();
    chunks[0] = (CHUNK_CLASS, short);
    assert_eq!(open(m, BundleKind::Welcome, r0, &chunks, NOW_MS).err(), Some(BundleError::BadChunk));
    let mut chunks = good.clone();
    chunks[0].0 = qxp_wire::body::OBJECT_CLASS_SMALL;
    assert_eq!(open(m, BundleKind::Welcome, r0, &chunks, NOW_MS).err(), Some(BundleError::BadChunk));

    assert_eq!(open(m, BundleKind::Commit, r0, &good, NOW_MS).err(), Some(BundleError::WrongKind));
    let after = u64::from(m.expiry.hours()) * 3_600_000 + 1;
    assert_eq!(open(m, BundleKind::Welcome, r0, &good, after).err(), Some(BundleError::Expired));
    assert_eq!(open(m, BundleKind::Welcome, ReplicaIndex::new(2), &good, NOW_MS).err(), Some(BundleError::BadReplica));
    assert_eq!(&open(m, BundleKind::Welcome, r0, &good, NOW_MS).unwrap()[..], &content[..]);
}

#[test]
fn a_manifest_lying_about_the_content_is_refused() {
    let content = pattern(2 * SEGMENT_LEN + 1);
    let bundle = seal(BundleKind::Welcome, &content, audience(1, ReplicaCount::ONE), NOW_MS).unwrap();
    let chunks = replica_chunks(&bundle, 0);
    let r0 = ReplicaIndex::new(0);

    let mut other_hash = bundle.manifest.clone();
    other_hash.hash = ContentHash::of(b"another commit");
    assert_eq!(open(&other_hash, BundleKind::Welcome, r0, &chunks, NOW_MS).err(), Some(BundleError::HashMismatch));

    // A shorter length with the same chunk count: the bytes past it are
    // not zero.
    let mut shorter = bundle.manifest.clone();
    shorter.len -= 1;
    assert_eq!(open(&shorter, BundleKind::Welcome, r0, &chunks, NOW_MS).err(), Some(BundleError::BadPadding));

    // Two chunks instead of three: chunk 1 was not sealed as the last.
    let mut truncated = bundle.manifest.clone();
    truncated.len = (2 * SEGMENT_LEN) as u32;
    truncated.chunks = ChunkCount::for_len(2 * SEGMENT_LEN).unwrap();
    assert_eq!(open(&truncated, BundleKind::Welcome, r0, &chunks[..2], NOW_MS).err(), Some(BundleError::ChunkAuth));

    let mut other_kind = bundle.manifest.clone();
    other_kind.kind = BundleKind::Commit;
    assert_eq!(open(&other_kind, BundleKind::Commit, r0, &chunks, NOW_MS).err(), Some(BundleError::ChunkAuth));
}

#[test]
fn manifest_round_trip_and_hostile_bytes() {
    let bundle = fixed(&pattern(139_000), 2);
    let bytes = bundle.manifest.encode();
    assert_eq!(bytes.len(), MANIFEST_LEN);
    assert_eq!(Manifest::decode(&bytes).unwrap(), bundle.manifest);

    let with = |at: usize, v: &[u8]| {
        let mut b = bytes.to_vec();
        b[at..at + v.len()].copy_from_slice(v);
        Manifest::decode(&b).err()
    };
    assert_eq!(Manifest::decode(&[]).err(), Some(BundleError::Malformed));
    assert_eq!(Manifest::decode(&bytes[..76]).err(), Some(BundleError::Malformed));
    assert_eq!(Manifest::decode(&[&bytes[..], &[0]].concat()).err(), Some(BundleError::Malformed));
    assert_eq!(with(0, &[2]), Some(BundleError::UnsupportedVersion));
    assert_eq!(with(0, &[0]), Some(BundleError::UnsupportedVersion));
    assert_eq!(with(1, &[0]), Some(BundleError::UnknownKind));
    assert_eq!(with(1, &[9]), Some(BundleError::UnknownKind));
    assert_eq!(with(2, &[0]), Some(BundleError::BadReplica));
    assert_eq!(with(2, &[17]), Some(BundleError::BadReplica));
    assert_eq!(with(3, &[0, 4]), Some(BundleError::Malformed), "chunk count not the Padmé count");
    assert_eq!(with(3, &[0, 0]), Some(BundleError::Malformed));
    assert_eq!(with(5, &[0, 0, 0, 0]), Some(BundleError::Malformed), "empty content");
    assert_eq!(with(5, &[0xff, 0xff, 0xff, 0xff]), Some(BundleError::TooLarge));
    // 1 024 chunks of 16 replicas exceed the object budget.
    let len = (1_024 * SEGMENT_LEN) as u32;
    let mut b = bytes.to_vec();
    b[2] = 16;
    b[3..5].copy_from_slice(&1_024u16.to_be_bytes());
    b[5..9].copy_from_slice(&len.to_be_bytes());
    assert_eq!(Manifest::decode(&b).err(), Some(BundleError::BadReplica));
    b[2] = 2;
    assert!(Manifest::decode(&b).is_ok());
}

#[test]
fn carried_round_trip_and_hostile_bytes() {
    let bundle = fixed(&pattern(139_000), 2);
    for carried in [Carried::Inline(vec![7; 10]), bundle.carried(ReplicaIndex::new(1)).unwrap()] {
        assert_eq!(Carried::decode(&carried.encode()).unwrap(), carried);
    }
    assert_eq!(bundle.carried(ReplicaIndex::new(2)).err(), Some(BundleError::BadReplica));
    let chunked = bundle.carried(ReplicaIndex::new(0)).unwrap().encode();
    assert_eq!(chunked.len(), 2 + MANIFEST_LEN);
    let mut bad_replica = chunked.clone();
    bad_replica[1] = 2;
    assert_eq!(Carried::decode(&bad_replica).err(), Some(BundleError::BadReplica));
    for hostile in [&[][..], &[1], &[0, 1, 2], &[3, 0], &chunked[..chunked.len() - 1]] {
        assert!(Carried::decode(hostile).is_err(), "{hostile:?}");
    }
}

#[test]
fn padme_matches_the_paper() {
    // At most 12 % overhead (11.6 % worst case up to 2 048).
    let expected = [(0, 0), (1, 1), (2, 2), (3, 3), (9, 10), (17, 18), (33, 36), (100, 104), (241, 256), (1_025, 1_088)];
    for (n, p) in expected {
        assert_eq!(padme(n), p, "{n}");
    }
    for n in 1..=MAX_CHUNKS {
        let p = padme(n);
        assert!(p >= n && p <= MAX_CHUNKS && (p - n) * 100 <= n * 12, "{n} -> {p}");
    }
}

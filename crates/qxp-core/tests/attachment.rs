#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use qxp_core::attachment::{
    assign_replicas, chunk_locator, delete_cap, open_chunk, open_file, seal_file, AttachmentError, AttachmentTtl,
    ChunkIndex, ClaimedMime, ContentHash, ExpiryHour, FileKind, FileName, Manifest, ManifestVersion, ReplicaCount,
    ReplicaIndex, SealedFile, SizeClass, MANIFEST_FIXED_LEN, MAX_FILE_LEN,
};
use qxp_core::envelope::cap_hash;

const NOW_MS: u64 = 1_761_264_000_000;
/// File bytes in a large version 3 segment (59 376 less the link).
const PAYLOAD: usize = 59_344;

fn mime() -> ClaimedMime {
    ClaimedMime::parse("video/mp4").unwrap()
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) | 1).collect()
}

const R0: ReplicaIndex = ReplicaIndex::new(0);

fn seal(plain: &[u8]) -> SealedFile {
    seal_replicas(plain, 1)
}

fn seal_replicas(plain: &[u8], replicas: u8) -> SealedFile {
    let replicas = ReplicaCount::new(replicas).unwrap();
    seal_file(plain, FileKind::Video, mime(), None, replicas, NOW_MS, AttachmentTtl::DEFAULT).unwrap()
}

/// Chunk contents of replica `r`, in index order.
fn replica(file: &SealedFile, r: u8) -> Vec<&[u8]> {
    file.chunks.iter().filter(|c| c.replica.get() == r).map(|c| c.content.as_slice()).collect()
}

fn contents(file: &SealedFile) -> Vec<&[u8]> {
    replica(file, 0)
}

/// The link chunk `i` must match.
fn link(file: &SealedFile, i: u32) -> ContentHash {
    *file.links.get(ChunkIndex::new(i)).unwrap()
}

fn open_at(file: &SealedFile, manifest: &Manifest, r: ReplicaIndex, i: u32, content: &[u8]) -> Result<Vec<u8>, AttachmentError> {
    open_chunk(manifest, r, ChunkIndex::new(i), content, &link(file, i)).map(|o| o.plain.to_vec())
}

/// Re-decodes the manifest after editing its bytes, as a forged manifest
/// would arrive.
fn edited(manifest: &Manifest, edit: impl FnOnce(&mut Vec<u8>)) -> Result<Manifest, AttachmentError> {
    let mut bytes = manifest.encode().to_vec();
    edit(&mut bytes);
    Manifest::decode(&bytes)
}

fn set_len_and_count(bytes: &mut [u8], len: u64, count: u32) {
    bytes[68..76].copy_from_slice(&len.to_be_bytes());
    bytes[76..80].copy_from_slice(&count.to_be_bytes());
}

#[test]
fn round_trip_at_class_and_segment_edges() {
    let small_max = SizeClass::Small.payload_len(ManifestVersion::V1);
    assert_eq!(small_max, 15_312);
    let cases = [
        (0, SizeClass::Small, 1),
        (1, SizeClass::Small, 1),
        (small_max, SizeClass::Small, 1),
        (small_max + 1, SizeClass::Large, 1),
        (PAYLOAD, SizeClass::Large, 1),
        (PAYLOAD + 1, SizeClass::Large, 2),
        (3 * PAYLOAD + 1, SizeClass::Large, 4),
        (9 * PAYLOAD - 5, SizeClass::Large, 10),
    ];
    for (len, class, count) in cases {
        let plain = data(len, 7);
        let file = seal(&plain);
        assert_eq!(file.manifest.size_class(), class, "len {len}");
        assert_eq!(file.manifest.chunk_count().get(), count, "len {len}");
        assert_eq!(file.chunks.len(), count as usize);
        assert!(file.chunks.iter().all(|c| c.content.len() == class.chunk_len()));
        let decoded = Manifest::decode(&file.manifest.encode()).unwrap();
        assert_eq!(open_file(&decoded, R0, &contents(&file)).unwrap().as_slice(), plain.as_slice());
    }
}

#[test]
fn chunk_counts_for_real_sizes() {
    let v3 = ManifestVersion::V1;
    let count = |len: u64| SizeClass::for_len(len, v3).chunk_count(len, v3).map(|c| c.get());
    assert_eq!(count(1_200_000), Ok(22));
    assert_eq!(count(25_000_000), Ok(432));
    assert_eq!(count(MAX_FILE_LEN), Ok(1_728));
    assert_eq!(count(MAX_FILE_LEN + 1), Err(AttachmentError::TooLarge));
}

#[test]
fn padding_chunks_are_authenticated_and_empty() {
    // 9 segments round up to 10 chunks; the tenth holds only padding.
    let plain = data(9 * PAYLOAD - 5, 1);
    let file = seal(&plain);
    assert_eq!(file.chunks.len(), 10);
    assert!(open_at(&file, &file.manifest, R0, 9, &file.chunks[9].content).unwrap().is_empty());
    let mut bad = file.chunks[9].content.clone();
    bad[0] ^= 1;
    assert_eq!(open_at(&file, &file.manifest, R0, 9, &bad), Err(AttachmentError::ChunkAuth));
}

#[test]
fn chunks_open_in_any_order_given_their_link() {
    let plain = data(3 * PAYLOAD, 2);
    let file = seal(&plain);
    for i in [2u32, 0, 1] {
        let part = open_at(&file, &file.manifest, R0, i, &file.chunks[i as usize].content).unwrap();
        let start = i as usize * PAYLOAD;
        assert_eq!(part.as_slice(), &plain[start..start + PAYLOAD]);
    }
}

#[test]
fn reordered_duplicated_and_swapped_chunks_fail() {
    let file = seal(&data(3 * PAYLOAD, 3));
    let c = contents(&file);
    assert_eq!(open_file(&file.manifest, R0, &[c[1], c[0], c[2]]), Err(AttachmentError::ChunkAuth));
    assert_eq!(open_file(&file.manifest, R0, &[c[0], c[0], c[2]]), Err(AttachmentError::ChunkAuth));
    assert_eq!(open_file(&file.manifest, R0, &[c[0], c[1], c[1]]), Err(AttachmentError::ChunkAuth));
    assert_eq!(open_at(&file, &file.manifest, R0, 1, c[2]), Err(AttachmentError::ChunkAuth));
    // The right chunk with the link of another position.
    let wrong = open_chunk(&file.manifest, R0, ChunkIndex::new(1), c[1], &link(&file, 2));
    assert_eq!(wrong.err(), Some(AttachmentError::BadLink));
}

#[test]
fn missing_or_extra_chunks_fail() {
    let file = seal(&data(3 * PAYLOAD, 4));
    let c = contents(&file);
    assert_eq!(open_file(&file.manifest, R0, &c[..2]), Err(AttachmentError::ChunkCountMismatch));
    assert_eq!(open_file(&file.manifest, R0, &[c[0], c[1], c[2], c[2]]), Err(AttachmentError::ChunkCountMismatch));
    let any = link(&file, 2);
    assert_eq!(open_chunk(&file.manifest, R0, ChunkIndex::new(3), c[2], &any).err(), Some(AttachmentError::BadIndex));
}

#[test]
fn truncation_and_last_flag_stripping_fail() {
    let file = seal(&data(3 * PAYLOAD, 5));
    let c = contents(&file);
    // A manifest that ends the file one chunk early: chunk 1 now must carry
    // the last flag, and the AAD count changed.
    let short = edited(&file.manifest, |b| set_len_and_count(b, 2 * PAYLOAD as u64, 2)).unwrap();
    assert_eq!(open_at(&file, &short, R0, 1, c[1]), Err(AttachmentError::ChunkAuth));
    assert_eq!(open_file(&short, R0, &c[..2]), Err(AttachmentError::ChunkAuth));
    // One that extends it: the real last chunk is opened without its flag.
    let long = edited(&file.manifest, |b| set_len_and_count(b, 4 * PAYLOAD as u64, 4)).unwrap();
    assert_eq!(open_at(&file, &long, R0, 2, c[2]), Err(AttachmentError::ChunkAuth));
}

#[test]
fn chunk_from_another_file_fails() {
    let a = seal(&data(2 * PAYLOAD, 6));
    let b = seal(&data(2 * PAYLOAD, 6));
    assert_ne!(a.chunks[0].content, b.chunks[0].content, "fresh key per file");
    assert_ne!(a.chunks[0].object_id, b.chunks[0].object_id);
    let mixed = [a.chunks[0].content.as_slice(), b.chunks[1].content.as_slice()];
    assert_eq!(open_file(&a.manifest, R0, &mixed), Err(AttachmentError::ChunkAuth));
}

#[test]
fn edited_manifest_fails() {
    let plain = data(PAYLOAD + 10, 8);
    let file = seal(&plain);
    let c = contents(&file);
    let wrong_key = edited(&file.manifest, |b| b[4] ^= 1).unwrap();
    assert_eq!(open_file(&wrong_key, R0, &c), Err(AttachmentError::ChunkAuth));
    // Another first link: chunk 0 is refused before anything is used.
    let wrong_root = edited(&file.manifest, |b| b[36] ^= 1).unwrap();
    assert_eq!(open_file(&wrong_root, R0, &c), Err(AttachmentError::BadLink));
    // One byte shorter with the same count: the links bind the length.
    let shorter = edited(&file.manifest, |b| set_len_and_count(b, plain.len() as u64 - 1, 2)).unwrap();
    assert_eq!(open_file(&shorter, R0, &c), Err(AttachmentError::BadLink));
}

#[test]
fn altered_chunk_bytes_fail() {
    let file = seal(&data(1_000, 9));
    let class = file.manifest.size_class();
    for pos in [0, 500, class.chunk_len() - 1] {
        let mut bad = file.chunks[0].content.clone();
        bad[pos] ^= 0x80;
        assert_eq!(open_at(&file, &file.manifest, R0, 0, &bad), Err(AttachmentError::ChunkAuth));
    }
    let short = &file.chunks[0].content[1..];
    assert_eq!(open_at(&file, &file.manifest, R0, 0, short), Err(AttachmentError::BadChunkLength));
}

#[test]
fn capabilities_split_read_from_delete() {
    let file = seal_replicas(&data(2 * PAYLOAD, 10), 2);
    for chunk in &file.chunks {
        let locator = file.manifest.locator(chunk.replica, chunk.index).unwrap();
        assert_eq!(chunk.object_id, locator.object_id);
        assert_eq!(chunk.read_cap_hash, cap_hash(locator.read_cap.as_bytes()));
        let delete = delete_cap(&file.delete_seed, chunk.replica, chunk.index).unwrap();
        assert_eq!(chunk.delete_cap_hash, cap_hash(delete.as_bytes()));
        assert_ne!(delete.as_bytes(), locator.read_cap.as_bytes());
    }
}

#[test]
fn replicas_share_no_id_capability_or_ciphertext() {
    let file = seal_replicas(&data(3 * PAYLOAD, 11), 4);
    assert_eq!(file.chunks.len(), 12);
    let mut ids: Vec<_> = file.chunks.iter().map(|c| *c.object_id.as_bytes()).collect();
    let mut reads: Vec<_> = file.chunks.iter().map(|c| c.read_cap_hash).collect();
    let mut deletes: Vec<_> = file.chunks.iter().map(|c| c.delete_cap_hash).collect();
    let mut bodies: Vec<_> = file.chunks.iter().map(|c| c.content.clone()).collect();
    for v in [&mut ids, &mut reads, &mut deletes] {
        v.sort_unstable();
        v.dedup();
        assert_eq!(v.len(), 12);
    }
    bodies.sort_unstable();
    bodies.dedup();
    assert_eq!(bodies.len(), 12);
    for r in 0..4 {
        let opened = open_file(&file.manifest, ReplicaIndex::new(r), &replica(&file, r)).unwrap();
        assert_eq!(opened.len(), 3 * PAYLOAD);
    }
    // Same derivation for a recipient who only has the manifest.
    let index = ChunkIndex::new(1);
    let via_key = chunk_locator(file.manifest.file_key(), ReplicaIndex::new(3), index).unwrap();
    assert_eq!(file.manifest.locator(ReplicaIndex::new(3), index).unwrap(), via_key);
}

#[test]
fn chunk_of_another_replica_fails() {
    let file = seal_replicas(&data(2 * PAYLOAD, 12), 2);
    let (r0, r1) = (replica(&file, 0), replica(&file, 1));
    let r1_index = ReplicaIndex::new(1);
    assert_eq!(open_at(&file, &file.manifest, r1_index, 0, r0[0]), Err(AttachmentError::ChunkAuth));
    assert_eq!(open_file(&file.manifest, R0, &[r0[0], r1[1]]), Err(AttachmentError::ChunkAuth));
    let r2 = ReplicaIndex::new(2);
    assert_eq!(open_at(&file, &file.manifest, r2, 0, r0[0]), Err(AttachmentError::BadReplica));
    assert_eq!(file.manifest.locator(r2, ChunkIndex::new(0)), Err(AttachmentError::BadReplica));
}

#[test]
fn replica_budget_is_enforced() {
    // 22 chunks × 16 replicas = 352 objects: allowed. 432 × 16 is not.
    assert_eq!(seal_replicas(&data(1_200_000, 1), 16).chunks.len(), 352);
    let big = data(25_000_000, 2);
    let refused = seal_file(&big, FileKind::Video, mime(), None, ReplicaCount::new(5).unwrap(), NOW_MS, AttachmentTtl::DEFAULT);
    assert_eq!(refused.err().map(|e| e.to_string()), Some("replica count or index out of range".into()));
    assert_eq!(ReplicaCount::new(0), Err(AttachmentError::BadReplica));
    assert_eq!(ReplicaCount::new(17), Err(AttachmentError::BadReplica));
}

#[test]
fn assignment_spreads_members_and_changes_per_file() {
    let leaves: Vec<u32> = (0..10).collect();
    let r = ReplicaCount::new(4).unwrap();
    let a = assign_replicas(seal(&[1]).manifest.file_key(), r, &leaves).unwrap();
    let b = assign_replicas(seal(&[1]).manifest.file_key(), r, &leaves).unwrap();
    let mut per_replica = [0u8; 4];
    for (_, replica) in &a {
        per_replica[usize::from(replica.get())] += 1;
    }
    assert_eq!(per_replica, [3, 3, 2, 2]);
    let mut seen: Vec<u32> = a.iter().map(|(leaf, _)| *leaf).collect();
    seen.sort_unstable();
    assert_eq!(seen, leaves);
    // 10! orders: two fresh keys giving the same one is a failure.
    assert_ne!(a, b);
}

#[test]
fn decoder_rejects_malformed_manifests() {
    let file = seal_file(
        &data(100, 12),
        FileKind::File,
        ClaimedMime::parse("text/plain").unwrap(),
        Some(FileName::parse("notes.txt").unwrap()),
        ReplicaCount::new(2).unwrap(),
        NOW_MS,
        AttachmentTtl::DEFAULT,
    )
    .unwrap();
    let good = file.manifest.encode().to_vec();
    assert_eq!(Manifest::decode(&good).unwrap().name().unwrap().as_str(), "notes.txt");
    let with = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        edit(&mut b);
        Manifest::decode(&b).err()
    };
    use AttachmentError::*;
    assert_eq!(Manifest::decode(&[]).err(), Some(Malformed));
    assert_eq!(Manifest::decode(&good[..MANIFEST_FIXED_LEN]).err(), Some(Malformed));
    assert_eq!(with(&|b| b.push(0)), Some(Malformed), "trailing byte");
    assert_eq!(with(&|b| { b.pop(); }), Some(Malformed), "short by one");
    assert_eq!(with(&|b| b[0] = 2), Some(UnsupportedVersion));
    assert_eq!(with(&|b| b[0] = 4), Some(UnsupportedVersion));
    assert_eq!(with(&|b| b[0] = 0), Some(UnsupportedVersion));
    assert_eq!(with(&|b| b[1] = 2), Some(Malformed), "class the length does not imply");
    assert_eq!(with(&|b| b[1] = 3), Some(Malformed), "unknown class");
    assert_eq!(with(&|b| b[2] = 0), Some(Malformed), "unknown kind");
    assert_eq!(with(&|b| b[2] = FileKind::Image.to_u8()), Some(BadName), "name on an image");
    assert_eq!(with(&|b| b[79] = 2), Some(Malformed), "count the length does not imply");
    assert_eq!(with(&|b| b[3] = 0), Some(BadReplica));
    assert_eq!(with(&|b| b[3] = 17), Some(BadReplica));
    assert_eq!(Manifest::decode(&good).unwrap().replicas().get(), 2);
    assert_eq!(with(&|b| set_len_and_count(b, MAX_FILE_LEN + 1, 1_729)), Some(TooLarge));
    assert_eq!(with(&|b| set_len_and_count(b, u64::MAX, u32::MAX)), Some(TooLarge));
    assert_eq!(with(&|b| set_len_and_count(b, 100, 4_096)), Some(Malformed), "oversize count");
    assert_eq!(with(&|b| b[86] = b'T'), Some(BadMime), "uppercase MIME");
    assert_eq!(with(&|b| b[90] = b'_'), Some(BadMime), "no slash");
    assert_eq!(with(&|b| b[84] = 2), Some(Malformed), "MIME shorter than a/b");
    assert_eq!(with(&|b| b[96] = b'/'), Some(BadName), "path in the name");
    assert_eq!(with(&|b| b[96] = 0x0a), Some(BadName), "control character");
    assert_eq!(with(&|b| b[96] = 0xff), Some(BadName), "not UTF-8");
}

#[test]
fn a_name_is_shown_without_direction_marks() {
    let shown = |n: &str| FileName::parse(n).unwrap().shown();
    assert_eq!(shown("invoice\u{202e}fdp.exe").as_deref(), Some("invoicefdp.exe"));
    assert_eq!(shown("\u{2066}a\u{2069}\u{200f}\u{61c}b.txt").as_deref(), Some("ab.txt"));
    assert_eq!(shown("\u{202e}\u{202c}"), None);
    assert_eq!(shown("été 日本.txt").as_deref(), Some("été 日本.txt"));
}

#[test]
fn seal_refuses_bad_inputs() {
    let name = Some(FileName::parse("a.png").unwrap());
    let refused = seal_file(&[1], FileKind::Image, mime(), name, ReplicaCount::ONE, NOW_MS, AttachmentTtl::DEFAULT);
    assert_eq!(refused.err().map(|e| e.to_string()), Some("file name malformed".into()));
    assert_eq!(AttachmentTtl::new(0), Err(AttachmentError::BadExpiry));
    assert_eq!(AttachmentTtl::new(169), Err(AttachmentError::BadExpiry));
    for bad in ["", ".", "..", "a/b", "a\\b", "a\u{7}b", &"x".repeat(129)] {
        assert_eq!(FileName::parse(bad), Err(AttachmentError::BadName), "{bad:?}");
    }
    for bad in ["", "video", "/mp4", "video/", "Video/mp4", "video/mp4 ", "video/m p4", "-a/b", "a/b/c"] {
        assert_eq!(ClaimedMime::parse(bad), Err(AttachmentError::BadMime), "{bad:?}");
    }
    assert!(ClaimedMime::parse("application/vnd.api+json").is_ok());
}

#[test]
fn expiry_is_at_most_7_days() {
    let file = seal(&[1, 2, 3]);
    let expiry = file.manifest.expiry();
    assert_eq!(expiry, ExpiryHour::from_hours((NOW_MS / 3_600_000 + 168) as u32));
    assert_eq!(expiry.check(NOW_MS), Ok(()));
    assert_eq!(expiry.check(u64::from(expiry.hours()) * 3_600_000), Err(AttachmentError::Expired));
    let far = ExpiryHour::from_hours(expiry.hours() + 2);
    assert_eq!(far.check(NOW_MS), Err(AttachmentError::BadExpiry));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn seal_open_round_trip(len in 0usize..200_000, seed in any::<u8>(), replicas in 1u8..=3) {
        let plain = data(len, seed);
        let file = seal_replicas(&plain, replicas);
        let manifest = Manifest::decode(&file.manifest.encode()).unwrap();
        let mut ids = std::collections::HashSet::new();
        for r in 0..replicas {
            let opened = open_file(&manifest, ReplicaIndex::new(r), &replica(&file, r)).unwrap();
            prop_assert_eq!(opened.as_slice(), plain.as_slice());
        }
        for chunk in &file.chunks {
            prop_assert!(ids.insert(*chunk.object_id.as_bytes()));
            prop_assert!(ids.insert(chunk.read_cap_hash));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn decoder_never_panics_and_reencodes_exactly(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(m) = Manifest::decode(&bytes) {
            let again = m.encode();
            prop_assert_eq!(again.as_slice(), bytes.as_slice());
        }
    }

    #[test]
    fn decoder_survives_edits_of_a_valid_manifest(pos in 0usize..120, value in any::<u8>()) {
        let file = seal(&data(PAYLOAD * 2, 1));
        let mut bytes = file.manifest.encode().to_vec();
        if let Some(b) = bytes.get_mut(pos) {
            *b = value;
        }
        if let Ok(m) = Manifest::decode(&bytes) {
            let again = m.encode();
            prop_assert_eq!(again.as_slice(), bytes.as_slice());
        }
    }
}

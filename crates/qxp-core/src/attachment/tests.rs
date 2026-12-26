use chacha20poly1305::aead::Aead;

use super::*;

fn fixed() -> Fresh {
    Fresh {
        key: FileKey::from_bytes([0x11; 32]),
        delete_seed: DeleteSeed::from_bytes([0x33; 32]),
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

const KAT_LEN: usize = 130_000;

fn sealed_kat() -> SealedFile {
    let header = Header {
        kind: FileKind::File,
        mime: ClaimedMime::parse("application/octet-stream").unwrap(),
        name: None,
        replicas: ReplicaCount::new(2).unwrap(),
        expiry: ExpiryHour::from_hours(490_000),
        media: None,
    };
    seal_with(fixed(), header, &pattern(KAT_LEN)).unwrap()
}

/// The plaintext of segment `i` of the KAT file built by hand: its 59 344
/// file bytes zero-padded, then the hash of the next segment (zeros in
/// the last), each hash SHA-256("qxp/sarcina/v3/link" ‖ u64 len ‖ u32 c ‖
/// u32 i ‖ segment) computed from the last segment back.
fn kat_segments(data: &[u8], chunks: u32) -> Vec<Vec<u8>> {
    let (segment, payload) = (SizeClass::Large.segment_len(), 59_344);
    let mut out = vec![Vec::new(); chunks as usize];
    let mut next = [0u8; 32];
    for i in (0..chunks as usize).rev() {
        let mut plain = vec![0u8; segment];
        let start = (i * payload).min(data.len());
        let part = &data[start..data.len().min(start + payload)];
        plain[..part.len()].copy_from_slice(part);
        plain[payload..].copy_from_slice(&next);
        next = crate::kdf::sha256(&[
            b"qxp/sarcina/v3/link",
            &(data.len() as u64).to_be_bytes(),
            &chunks.to_be_bytes(),
            &(i as u32).to_be_bytes(),
            &plain,
        ]);
        out[i] = plain;
    }
    out
}

#[test]
fn stream_nonce_is_prefix_counter_and_last_flag() {
    // Pins the StreamBE32 layout and the version 3 segments against a plain
    // ChaCha20-Poly1305 call over segments built by hand.
    let file = sealed_kat();
    assert_eq!(file.chunks.len(), 6);
    let data = pattern(KAT_LEN);
    let segments = kat_segments(&data, 3);
    let root: [u8; 32] = crate::kdf::sha256(&[
        b"qxp/sarcina/v3/link",
        &(KAT_LEN as u64).to_be_bytes(),
        &3u32.to_be_bytes(),
        &0u32.to_be_bytes(),
        &segments[0],
    ]);
    assert_eq!(file.manifest.hash.as_bytes(), &root, "the manifest holds the first link");
    let chunks = ChunkCount::new(3).unwrap();
    for chunk in &file.chunks {
        let (r, i) = (chunk.replica, chunk.index);
        let key = keys::replica_key(&file.manifest.key, r).unwrap();
        let mut nonce = [0u8; 12];
        nonce[..7].copy_from_slice(&keys::replica_nonce(&file.manifest.key, r).unwrap());
        nonce[7..11].copy_from_slice(&i.get().to_be_bytes());
        nonce[11] = u8::from(i == chunks.last());
        let plain = &segments[i.get() as usize];
        let mut aad = *b"qxp/sarcina/v3\0\0\0\0\0\0\0\0\0";
        aad[14] = r.get();
        aad[15..19].copy_from_slice(&3u32.to_be_bytes());
        aad[19..].copy_from_slice(&i.get().to_be_bytes());
        assert_eq!(aad, chunk_aad(ManifestVersion::V1, r, chunks, i));
        let expected = ChaCha20Poly1305::new(key.as_ref().into())
            .encrypt(&nonce.into(), Payload { msg: plain, aad: &aad })
            .unwrap();
        assert_eq!(chunk.content, expected, "replica {r:?} chunk {i:?}");
    }
}

#[test]
fn known_answer() {
    let file = sealed_kat();
    let digests: Vec<String> = file.chunks.iter().map(|c| hex::encode(crate::kdf::sha256(&[&c.content]))).collect();
    let ids: Vec<String> = file.chunks.iter().map(|c| hex::encode(c.object_id.as_bytes())).collect();
    assert_eq!(digests, KAT_CHUNK_SHA256);
    assert_eq!(ids, KAT_OBJECT_IDS);
    assert_eq!(hex::encode(file.chunks[0].read_cap_hash), KAT_READ_CAP_HASH_0);
    assert_eq!(hex::encode(file.chunks[0].delete_cap_hash), KAT_DELETE_CAP_HASH_0);
}

#[test]
fn replica_assignment_known_answer() {
    let file = sealed_kat();
    let got = assign_replicas(&file.manifest.key, ReplicaCount::new(3).unwrap(), &[0, 1, 2, 3, 5, 8, 13]).unwrap();
    let got: Vec<(u32, u8)> = got.into_iter().map(|(leaf, r)| (leaf, r.get())).collect();
    assert_eq!(got, [(13, 0), (8, 1), (3, 2), (1, 0), (5, 1), (0, 2), (2, 0)]);
    assert_eq!(
        assign_replicas(&file.manifest.key, ReplicaCount::ONE, &[4, 7, 4]),
        Err(AttachmentError::Malformed),
        "duplicate leaf"
    );
}

const KAT_CHUNK_SHA256: [&str; 6] = [
    "03bd8cfce7e6422ad4c8e4313d0ab66ed767e9972978c6e93dc9c48fe0f58575",
    "9ce7410d37b778cdb4346bb13d3d7f1a699a03c46a364dd3bd89f7b2b6f4be93",
    "602cb2fa39b4acd2b88c859676401cd023558c9b61eb0c0f5d72f8b31dda7c2f",
    "59a9c9dff7b5830859229b3d048eedcf0368f2d04865a910169442dc06f6127c",
    "fbb2441f79320ad233314abbbad82b31b113968a12d3dec4c87df1b7e1a49486",
    "44ad2dd33989a0df67741a78d61653414b75900ece898514fb0e623130fb7d1b",
];
// Ids, capability hashes and the assignment above reproduced with Python's
// hmac/hashlib (RFC 5869 by hand), independent of the hkdf crate.
const KAT_OBJECT_IDS: [&str; 6] = [
    "1363d6620377b9510ec35d489ef31e049703716b0d3f346d5a0853fed88e167e",
    "4029e7d27ddcc1c8137837a27cd250aee2de20a62afd2647d470af80568d1726",
    "e23901eefe0e50bf388b1c2436f73465422647c6f4789ebe185426f9ed044593",
    "2ed8e057ca70cc66ff8f43ef78de8bb11d6af734f4e37d0c829dbe5f6f4be5eb",
    "76c78c4ef50160ec238e2733c27dc27ded0bb6323eb4a916f9a3e043a4d94d2d",
    "888b261ea5cb48d503bde281cf106c08cea4a26006d7f60d8af66fcd543b802f",
];
const KAT_READ_CAP_HASH_0: &str = "46f8dbdef1c1152fbd72e2d1d8a080c179eaa3da0bdd7388f2f42f92c67faf81";
const KAT_DELETE_CAP_HASH_0: &str = "0ce1b56bfecf9530f0fd5e142c7b995d8b18b8ebc0a6d9690133114772525951";

#[test]
fn padme_matches_the_paper() {
    let cases = [(1, 1), (2, 2), (3, 3), (9, 10), (21, 22), (169, 176), (422, 432), (1_685, 1_728), (2_048, 2_048)];
    for (n, padded) in cases {
        assert_eq!(padme(n), padded, "padme({n})");
    }
    for n in 1..=MAX_CHUNKS {
        let p = padme(n);
        assert!(p >= n && u64::from(p - n) * 100 <= u64::from(n) * 12, "padme({n}) = {p}");
    }
}

#[test]
fn reads_and_replica_budget() {
    assert_eq!([1, 2, 3, 5, 1_000].map(reads_per_chunk), [2, 4, 8, 16, 2_048]);
    let chunks = |n| ChunkCount::new(n).unwrap();
    let standard = ReplicaCount::new(4).unwrap();
    let maximal = ReplicaCount::new(ReplicaCount::MAX).unwrap();
    assert_eq!(ReplicaCount::choose(1, standard, chunks(176)).get(), 1);
    assert_eq!(ReplicaCount::choose(0, standard, chunks(176)).get(), 1);
    assert_eq!(ReplicaCount::choose(10, standard, chunks(176)).get(), 4);
    assert_eq!(ReplicaCount::choose(10, maximal, chunks(176)).get(), 10);
    assert_eq!(ReplicaCount::choose(100, maximal, chunks(176)).get(), 11);
    assert_eq!(ReplicaCount::choose(100, maximal, chunks(1_728)).get(), 1);
}

#[test]
fn derivation_labels_are_prefix_free() {
    use keys::*;
    let labels = [LABEL_KEY, LABEL_NONCE, LABEL_ID, LABEL_READ_CAP, LABEL_DELETE_CAP, LABEL_SLOT];
    for a in labels {
        for b in labels {
            assert!(a == b || !a.starts_with(b), "{a:?} / {b:?}");
        }
    }
}

#[test]
fn a_chunk_sealed_alone_equals_the_one_of_the_whole_file() {
    let file = sealed_kat();
    let data = pattern(KAT_LEN);
    for chunk in &file.chunks {
        let again = seal_chunk(&file.manifest, &file.delete_seed, &data, &file.links, chunk.replica, chunk.index).unwrap();
        assert_eq!(again.content, chunk.content, "replica {:?} chunk {:?}", chunk.replica, chunk.index);
        assert_eq!(
            (again.object_id, again.read_cap_hash, again.delete_cap_hash),
            (chunk.object_id, chunk.read_cap_hash, chunk.delete_cap_hash)
        );
    }
    assert_eq!(
        seal_chunk(&file.manifest, &file.delete_seed, &data[1..], &file.links, ReplicaIndex::new(0), ChunkIndex::new(0)).err(),
        Some(AttachmentError::ChunkCountMismatch)
    );
    assert_eq!(
        seal_chunk(&file.manifest, &file.delete_seed, &data, &file.links, ReplicaIndex::new(2), ChunkIndex::new(0)).err(),
        Some(AttachmentError::BadReplica)
    );
    let no_links = Links(Vec::new());
    assert_eq!(
        seal_chunk(&file.manifest, &file.delete_seed, &data, &no_links, ReplicaIndex::new(0), ChunkIndex::new(0)).err(),
        Some(AttachmentError::ChunkCountMismatch),
        "a version 3 chunk needs the links"
    );
}

/// What a recipient who leaks the stream key lets the Poste do: serve a
/// chunk of other bytes sealed under the right key, position and AAD. The
/// tag verifies; the link the chunk before it carried does not.
#[test]
fn a_chunk_sealed_under_the_right_key_by_someone_else_is_refused() {
    let genuine = sealed_kat();
    let mut other = pattern(KAT_LEN);
    other[70_000] ^= 1;
    let header = Header {
        kind: FileKind::File,
        mime: ClaimedMime::parse("application/octet-stream").unwrap(),
        name: None,
        replicas: ReplicaCount::new(2).unwrap(),
        expiry: ExpiryHour::from_hours(490_000),
        media: None,
    };
    let forged = seal_with(fixed(), header, &other).unwrap();
    let r0 = ReplicaIndex::new(0);
    // Chunk 0 differs too: it carries the hash of chunk 1.
    assert_ne!(forged.chunks[0].content, genuine.chunks[0].content);
    let link1 = *genuine.links.get(ChunkIndex::new(1)).unwrap();
    let real = open_chunk(&genuine.manifest, r0, ChunkIndex::new(1), &genuine.chunks[1].content, &link1).unwrap();
    assert_eq!(real.plain.as_slice(), &pattern(KAT_LEN)[59_344..118_688]);
    let refused = open_chunk(&genuine.manifest, r0, ChunkIndex::new(1), &forged.chunks[1].content, &link1);
    assert_eq!(refused.err(), Some(AttachmentError::BadLink));
    let whole = [genuine.chunks[0].content.as_slice(), &forged.chunks[1].content, &genuine.chunks[2].content];
    assert_eq!(open_file(&genuine.manifest, r0, &whole).err(), Some(AttachmentError::BadLink));
}

/// A voice memo's waveform summarises its frames: at most one sample per
/// 20 ms frame of the announced duration, which is whole frames. Checked
/// when the manifest is decoded, before the waveform is drawn.
#[test]
fn a_voice_waveform_never_outnumbers_its_frames() {
    use AttachmentError::BadMedia;
    // 100 ms: 5 frames.
    assert!(MediaInfo::new(FileKind::Voice, 100, vec![1; 5]).is_ok());
    assert_eq!(MediaInfo::new(FileKind::Voice, 100, vec![1; 6]).err(), Some(BadMedia));
    assert_eq!(MediaInfo::new(FileKind::Voice, 110, vec![1]).err(), Some(BadMedia), "not whole frames");
    assert_eq!(MediaInfo::new(FileKind::Voice, 19, vec![1]).err(), Some(BadMedia), "under one frame");
    assert!(MediaInfo::new(FileKind::Voice, 20, vec![255]).is_ok());
    assert!(MediaInfo::new(FileKind::Voice, 1_280, vec![0; 64]).is_ok());

    let memo = super::pack_voice(crate::model::VoiceBitrate::Kbps16, &[1; 250 * 40], &[40; 250]).unwrap();
    let header = Header {
        kind: FileKind::Voice,
        mime: ClaimedMime::parse("audio/opus").unwrap(),
        name: None,
        replicas: ReplicaCount::ONE,
        expiry: ExpiryHour::from_hours(490_000),
        media: Some(MediaInfo::new(FileKind::Voice, 5_000, vec![7; 64]).unwrap()),
    };
    let good = seal_with(fixed(), header, &memo).unwrap().manifest.encode().to_vec();
    // Media block after the fixed part and "audio/opus": duration, then
    // the waveform. 1 260 ms is 63 frames, one fewer than the samples.
    let duration_at = MANIFEST_FIXED_LEN + 10;
    let with_duration = |ms: u32| {
        let mut bytes = good.clone();
        bytes[duration_at..duration_at + 4].copy_from_slice(&ms.to_be_bytes());
        Manifest::decode(&bytes).err()
    };
    assert_eq!(with_duration(5_000), None);
    assert_eq!(with_duration(1_280), None);
    assert_eq!(with_duration(1_260), Some(BadMedia));
    assert_eq!(with_duration(5_001), Some(BadMedia));
}

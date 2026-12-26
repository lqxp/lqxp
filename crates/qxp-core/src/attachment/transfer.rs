//! Upload and download records: what a device keeps to resume a transfer
//! after the connection, the page or the process went away. No I/O.
//!
//! A record holds the manifest (so the file key) and, for an upload, the
//! delete seed: it is a secret, stored only inside the encrypted client
//! state. Layout, integers big-endian:
//!
//! ```text
//! 0..4    "QXTR"
//! 4       u8   format, 1
//! 5       u8   direction: 1 upload, 2 download
//! 6..22        transfer id (random, local only)
//! 22..24  u16  manifest length
//! 24..         manifest
//! upload:      delete seed (32), then u16 read limit per replica
//! download:    u8 replica, then the link the next chunk must match: the
//!              manifest's first link before chunk 0, zeros once complete
//! then         bitmap of chunks done, ceil(n / 8) bytes, n = replicas ×
//!              chunks (upload) or chunks (download); unused bits zero
//! ```

use zeroize::Zeroizing;

use super::keys::{assign_replicas, delete_cap};
use super::manifest::{Manifest, MANIFEST_MAX_LEN};
use super::types::{
    reads_per_chunk, ChunkIndex, ClaimedMime, ContentHash, DeleteSeed, ExpiryHour, FileKey, FileKind,
    FileName, ManifestVersion, MediaInfo, ReplicaCount, ReplicaIndex, SizeClass, LINK_LEN, MAX_CHUNKS,
};
use super::{links_of, new_manifest, open_chunk, seal_chunk, AttachmentError, Header, Links, SealedChunk};
use crate::model::{DeleteCap, ObjectId};

const MAGIC: &[u8; 4] = b"QXTR";
const FORMAT: u8 = 1;
const UPLOAD: u8 = 1;
const DOWNLOAD: u8 = 2;
const HEADER_LEN: usize = 24;
/// Read limit the Poste accepts for one object.
pub const MAX_CHUNK_READS: u16 = 2_048;
/// Longest record: the largest manifest, 16 read limits and a full bitmap.
pub const TRANSFER_MAX_LEN: usize = HEADER_LEN + MANIFEST_MAX_LEN + 32 + 2 * ReplicaCount::MAX as usize + MAX_CHUNKS as usize / 8;
const NO_LINK: ContentHash = ContentHash::from_bytes([0; LINK_LEN]);
const HOUR_MS: u64 = 3_600_000;

/// Local name of a transfer; never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransferId([u8; 16]);

impl TransferId {
    fn generate() -> Result<Self, AttachmentError> {
        Ok(Self(crate::kdf::random().map_err(|_| AttachmentError::Random)?))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Chunks done, one bit each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkSet {
    bits: Vec<u8>,
    len: u32,
}

impl ChunkSet {
    fn new(len: u32) -> Self {
        Self { bits: vec![0; len.div_ceil(8) as usize], len }
    }

    fn parse(bytes: &[u8], len: u32) -> Result<Self, AttachmentError> {
        let set = Self { bits: bytes.to_vec(), len };
        if bytes.len() != len.div_ceil(8) as usize || set.count() != (0..len).filter(|&n| set.contains(n)).count() as u32 {
            return Err(AttachmentError::Malformed);
        }
        Ok(set)
    }

    #[must_use]
    pub fn contains(&self, n: u32) -> bool {
        n < self.len && self.bits[(n / 8) as usize] & (1 << (n % 8)) != 0
    }

    fn insert(&mut self, n: u32) {
        if n < self.len {
            self.bits[(n / 8) as usize] |= 1 << (n % 8);
        }
    }

    /// Bits set, unused bits of the last byte included (so a parse can
    /// compare it with the count of valid bits).
    #[must_use]
    pub fn count(&self) -> u32 {
        self.bits.iter().map(|b| b.count_ones()).sum()
    }

    #[must_use]
    pub const fn len(&self) -> u32 {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn is_full(&self) -> bool {
        self.count() == self.len
    }
}

/// What the manifest says about a file besides its bytes.
#[derive(Debug, Clone)]
pub struct FileInfo {
    pub kind: FileKind,
    pub mime: ClaimedMime,
    pub name: Option<FileName>,
    pub media: Option<MediaInfo>,
}

/// A file being uploaded: every chunk of every replica, each marked once
/// the Poste acknowledged it.
#[derive(Debug)]
pub struct Upload {
    id: TransferId,
    manifest: Manifest,
    delete_seed: DeleteSeed,
    reads: Vec<u16>,
    done: ChunkSet,
    /// Computed with the manifest, kept until `take_links` (never stored).
    links: Option<Links>,
}

impl core::fmt::Debug for Links {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Links(..)")
    }
}

impl Upload {
    /// Builds the manifest of `data` for the recipient devices `leaves`
    /// (MLS leaf indices, the sender's other devices included, this one
    /// excluded): one replica per device up to `cap` and the 2 048-object
    /// budget, each replica's read limit twice its members rounded up to a
    /// power of two. Nothing is encrypted yet.
    ///
    /// # Errors
    /// `TooLarge` past 100 MB, `BadName` for a name on a kind other than
    /// `File`, `BadReplica` when one replica would need more reads than
    /// the Poste allows, `Malformed` for a duplicate leaf, `Random`.
    pub fn prepare(
        data: &[u8],
        kind: FileKind,
        mime: ClaimedMime,
        name: Option<FileName>,
        leaves: &[u32],
        cap: ReplicaCount,
        expiry: ExpiryHour,
    ) -> Result<Self, AttachmentError> {
        Self::prepare_file(data, FileInfo { kind, mime, name, media: None }, leaves, cap, expiry)
    }

    /// [`Upload::prepare`] with the duration (and, for a voice memo, the
    /// waveform) the recipients see before they fetch the file.
    ///
    /// # Errors
    /// Those of `prepare`, and `BadMedia` for media details that do not
    /// fit the kind, a voice memo without them or past 15 minutes.
    pub fn prepare_file(
        data: &[u8],
        info: FileInfo,
        leaves: &[u32],
        cap: ReplicaCount,
        expiry: ExpiryHour,
    ) -> Result<Self, AttachmentError> {
        let FileInfo { kind, mime, name, media } = info;
        let len = u64::try_from(data.len()).map_err(|_| AttachmentError::TooLarge)?;
        let chunks = SizeClass::for_len(len, ManifestVersion::V1).chunk_count(len, ManifestVersion::V1)?;
        let devices = u32::try_from(leaves.len()).map_err(|_| AttachmentError::BadReplica)?;
        let replicas = ReplicaCount::choose(devices, cap, chunks);
        let header = Header { kind, mime, name, replicas, expiry, media };
        let (manifest, links) = new_manifest(FileKey::generate()?, header, data)?;
        let mut members = vec![0u32; usize::from(replicas.get())];
        for (_, replica) in assign_replicas(&manifest.key, replicas, leaves)? {
            members[usize::from(replica.get())] += 1;
        }
        let reads = members
            .into_iter()
            .map(|m| {
                let m = u16::try_from(m).map_err(|_| AttachmentError::BadReplica)?;
                u16::try_from(reads_per_chunk(m))
                    .ok()
                    .filter(|&r| r <= MAX_CHUNK_READS)
                    .ok_or(AttachmentError::BadReplica)
            })
            .collect::<Result<Vec<u16>, _>>()?;
        let total = u32::from(replicas.get()) * chunks.get();
        Ok(Self {
            id: TransferId::generate()?,
            manifest,
            delete_seed: DeleteSeed::generate()?,
            reads,
            done: ChunkSet::new(total),
            links: Some(links),
        })
    }

    /// The links of the file, computed with the manifest: hand them to
    /// `seal` with the bytes. A decoded record has none; `links` computes
    /// them again from the source.
    pub fn take_links(&mut self) -> Option<Links> {
        self.links.take()
    }

    #[must_use]
    pub fn id(&self) -> TransferId {
        self.id
    }

    /// The manifest to send to the recipients once the upload is complete.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Read limit of each chunk of `replica`.
    #[must_use]
    pub fn reads(&self, replica: ReplicaIndex) -> u16 {
        self.reads.get(usize::from(replica.get())).copied().unwrap_or(0)
    }

    /// Whether each of the devices `leaves`, those of the group when the
    /// message is sealed, can read its replica once within the read limits
    /// set when the upload began.
    #[must_use]
    pub fn fits(&self, leaves: &[u32]) -> bool {
        let Ok(assigned) = assign_replicas(&self.manifest.key, self.manifest.replicas, leaves) else {
            return false;
        };
        let mut readers = vec![0u16; self.reads.len()];
        for (_, replica) in assigned {
            readers[usize::from(replica.get())] += 1;
        }
        readers.iter().zip(&self.reads).all(|(n, max)| n <= max)
    }

    #[must_use]
    pub fn done(&self) -> &ChunkSet {
        &self.done
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.done.is_full()
    }

    fn slot(&self, replica: ReplicaIndex, index: ChunkIndex) -> u32 {
        u32::from(replica.get()) * self.manifest.chunks.get() + index.get()
    }

    /// Chunks not acknowledged yet, all replicas mixed in a random order,
    /// so the order of puts does not show where one replica ends.
    pub fn pending(&self) -> Result<Vec<(ReplicaIndex, ChunkIndex)>, AttachmentError> {
        let mut out: Vec<(ReplicaIndex, ChunkIndex)> = self
            .manifest
            .replicas
            .indices()
            .flat_map(|r| self.manifest.chunks.indices().map(move |i| (r, i)))
            .filter(|&(r, i)| !self.done.contains(self.slot(r, i)))
            .collect();
        for i in (1..out.len()).rev() {
            let j = crate::kdf::random_below(i as u64 + 1).map_err(|_| AttachmentError::Random)?;
            out.swap(i, j as usize);
        }
        Ok(out)
    }

    pub fn mark_done(&mut self, replica: ReplicaIndex, index: ChunkIndex) {
        let slot = self.slot(replica, index);
        self.done.insert(slot);
    }

    /// The links of the source, which `seal` needs; refuses a source that
    /// is not the file of the manifest (another file picked after a
    /// reload, or a truncated copy). Hashes the whole file once.
    pub fn links(&self, data: &[u8]) -> Result<Links, AttachmentError> {
        links_of(&self.manifest, data)
    }

    /// [`Upload::links`] when only the check is wanted.
    pub fn check_source(&self, data: &[u8]) -> Result<(), AttachmentError> {
        self.links(data).map(drop)
    }

    /// Chunk `index` of `replica`, encrypted from the source and its links.
    pub fn seal(&self, data: &[u8], links: &Links, replica: ReplicaIndex, index: ChunkIndex) -> Result<SealedChunk, AttachmentError> {
        seal_chunk(&self.manifest, &self.delete_seed, data, links, replica, index)
    }

    /// Lifetime to ask of the Poste at `now_ms`, in whole hours, so the
    /// objects never outlive the expiry the manifest announces.
    ///
    /// # Errors
    /// `Expired` when less than an hour is left (0 would ask for a
    /// 10-minute object).
    pub fn ttl_hours(&self, now_ms: u64) -> Result<u16, AttachmentError> {
        let left = (u64::from(self.manifest.expiry.hours()) * HOUR_MS).saturating_sub(now_ms) / HOUR_MS;
        u16::try_from(left).ok().filter(|&h| h > 0).ok_or(AttachmentError::Expired)
    }

    /// Object id and delete capability of every chunk of every replica,
    /// to cancel the upload.
    pub fn delete_caps(&self) -> Result<Vec<(ObjectId, DeleteCap)>, AttachmentError> {
        let mut out = Vec::with_capacity(self.done.len() as usize);
        for replica in self.manifest.replicas.indices() {
            for index in self.manifest.chunks.indices() {
                let locator = self.manifest.locator(replica, index)?;
                out.push((locator.object_id, delete_cap(&self.delete_seed, replica, index)?));
            }
        }
        Ok(out)
    }

    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = header(FORMAT, UPLOAD, &self.id, &self.manifest);
        out.extend_from_slice(self.delete_seed.as_bytes());
        for reads in &self.reads {
            out.extend_from_slice(&reads.to_be_bytes());
        }
        out.extend_from_slice(&self.done.bits);
        out
    }

    /// Parses exactly one upload record.
    ///
    /// # Errors
    /// `Malformed` for anything but a canonical upload record, or the
    /// manifest's own errors.
    pub fn decode(bytes: &[u8]) -> Result<Self, AttachmentError> {
        let (id, manifest, rest) = parse_header(bytes, UPLOAD)?;
        let replicas = usize::from(manifest.replicas.get());
        let (seed, rest) = split(rest, 32)?;
        let (reads, bitmap) = split(rest, 2 * replicas)?;
        let reads: Vec<u16> = reads.as_chunks::<2>().0.iter().map(|r| u16::from_be_bytes(*r)).collect();
        if reads.iter().any(|&r| !(2..=MAX_CHUNK_READS).contains(&r) || !r.is_power_of_two()) {
            return Err(AttachmentError::Malformed);
        }
        let total = manifest.replicas.get() as u32 * manifest.chunks.get();
        let done = ChunkSet::parse(bitmap, total)?;
        Ok(Self {
            id,
            manifest,
            delete_seed: DeleteSeed::from_bytes(seed.try_into().map_err(|_| AttachmentError::Malformed)?),
            reads,
            done,
            links: None,
        })
    }
}

/// A file being downloaded from one replica.
#[derive(Debug)]
pub struct Download {
    id: TransferId,
    manifest: Manifest,
    replica: ReplicaIndex,
    done: ChunkSet,
    /// What the next chunk must hash to.
    link: ContentHash,
}

impl Download {
    /// Starts downloading `replica` of the file.
    ///
    /// # Errors
    /// `BadReplica` past the manifest's replicas, `Random`.
    pub fn new(manifest: Manifest, replica: ReplicaIndex) -> Result<Self, AttachmentError> {
        if replica.get() >= manifest.replicas.get() {
            return Err(AttachmentError::BadReplica);
        }
        let chunks = manifest.chunks.get();
        let link = manifest.hash;
        Ok(Self { id: TransferId::generate()?, manifest, replica, done: ChunkSet::new(chunks), link })
    }

    /// Replica that device `leaf` reads, among the recipient devices
    /// `leaves` the sender counted.
    ///
    /// # Errors
    /// `BadReplica` when `leaf` is not among `leaves`, `Malformed` for a
    /// duplicate leaf.
    pub fn replica_of(manifest: &Manifest, leaf: u32, leaves: &[u32]) -> Result<ReplicaIndex, AttachmentError> {
        assign_replicas(&manifest.key, manifest.replicas, leaves)?
            .into_iter()
            .find(|&(l, _)| l == leaf)
            .map(|(_, r)| r)
            .ok_or(AttachmentError::BadReplica)
    }

    #[must_use]
    pub fn id(&self) -> TransferId {
        self.id
    }

    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    #[must_use]
    pub fn replica(&self) -> ReplicaIndex {
        self.replica
    }

    #[must_use]
    pub fn done(&self) -> &ChunkSet {
        &self.done
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.done.is_full()
    }

    /// First chunk not received yet: chunks come in order, so a player can
    /// start on the first ones.
    #[must_use]
    pub fn next_missing(&self) -> Option<ChunkIndex> {
        self.manifest.chunks.indices().find(|i| !self.done.contains(i.get()))
    }

    /// Decrypts and checks the next chunk (`index` must be
    /// [`Download::next_missing`]), then marks it: the record is ready for
    /// the following one, and can be stored with the plaintext.
    ///
    /// # Errors
    /// `BadIndex` for another index than the next one, and those of
    /// `open_chunk`; nothing changes on an error.
    pub fn open(&mut self, index: ChunkIndex, content: &[u8]) -> Result<Zeroizing<Vec<u8>>, AttachmentError> {
        if self.next_missing() != Some(index) {
            return Err(AttachmentError::BadIndex);
        }
        let opened = open_chunk(&self.manifest, self.replica, index, content, &self.link)?;
        self.done.insert(index.get());
        self.link = opened.next;
        Ok(opened.plain)
    }

    /// Checks a complete download: every chunk was checked against its
    /// link already, so `data` (the reassembled plaintext, if kept) only
    /// has to have the length.
    pub fn finish(&self, data: &[u8]) -> Result<(), AttachmentError> {
        if u64::try_from(data.len()).ok() != Some(self.manifest.len) {
            return Err(AttachmentError::HashMismatch);
        }
        self.finish_streamed()
    }

    /// [`Download::finish`] for a download streamed to the cache.
    pub fn finish_streamed(&self) -> Result<(), AttachmentError> {
        if !self.is_complete() {
            return Err(AttachmentError::ChunkCountMismatch);
        }
        Ok(())
    }

    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = header(FORMAT, DOWNLOAD, &self.id, &self.manifest);
        out.push(self.replica.get());
        out.extend_from_slice(self.link.as_bytes());
        out.extend_from_slice(&self.done.bits);
        out
    }

    /// Parses exactly one download record.
    ///
    /// # Errors
    /// `Malformed` for anything but a canonical download record,
    /// `BadReplica`, or the manifest's own errors.
    pub fn decode(bytes: &[u8]) -> Result<Self, AttachmentError> {
        let (id, manifest, rest) = parse_header(bytes, DOWNLOAD)?;
        let (&replica, rest) = rest.split_first().ok_or(AttachmentError::Malformed)?;
        let replica = ReplicaIndex::new(replica);
        if replica.get() >= manifest.replicas.get() {
            return Err(AttachmentError::BadReplica);
        }
        let (link, bitmap) = split(rest, LINK_LEN)?;
        let link = ContentHash::from_bytes(link.try_into().map_err(|_| AttachmentError::Malformed)?);
        let done = ChunkSet::parse(bitmap, manifest.chunks.get())?;
        // Before the first chunk and after the last the link is fixed; in
        // between it is whatever the last chunk carried.
        let fixed = match done.count() {
            _ if done.is_full() => Some(NO_LINK),
            0 => Some(manifest.hash),
            _ => None,
        };
        if fixed.is_some_and(|f| f != link) {
            return Err(AttachmentError::Malformed);
        }
        let in_order = done.count() == 0 || (0..done.count()).all(|i| done.contains(i));
        if !in_order {
            return Err(AttachmentError::Malformed);
        }
        Ok(Self { id, manifest, replica, done, link })
    }
}

fn header(format: u8, direction: u8, id: &TransferId, manifest: &Manifest) -> Zeroizing<Vec<u8>> {
    let encoded = manifest.encode();
    let mut out = Zeroizing::new(Vec::with_capacity(TRANSFER_MAX_LEN));
    out.extend_from_slice(MAGIC);
    out.push(format);
    out.push(direction);
    out.extend_from_slice(&id.0);
    // A manifest is at most 410 bytes.
    out.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
    out.extend_from_slice(&encoded);
    out
}

fn parse_header(bytes: &[u8], direction: u8) -> Result<(TransferId, Manifest, &[u8]), AttachmentError> {
    if bytes.len() < HEADER_LEN || bytes.len() > TRANSFER_MAX_LEN || &bytes[..4] != MAGIC {
        return Err(AttachmentError::Malformed);
    }
    if bytes[4] != FORMAT {
        return Err(AttachmentError::UnsupportedVersion);
    }
    if bytes[5] != direction {
        return Err(AttachmentError::Malformed);
    }
    let id = TransferId(bytes[6..22].try_into().map_err(|_| AttachmentError::Malformed)?);
    let len = usize::from(u16::from_be_bytes([bytes[22], bytes[23]]));
    let (manifest, rest) = split(&bytes[HEADER_LEN..], len)?;
    Ok((id, Manifest::decode(manifest)?, rest))
}

fn split(bytes: &[u8], at: usize) -> Result<(&[u8], &[u8]), AttachmentError> {
    if bytes.len() < at {
        return Err(AttachmentError::Malformed);
    }
    Ok(bytes.split_at(at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachment::AttachmentTtl;

    const T0: u64 = 1_761_264_000_000;

    fn expiry() -> ExpiryHour {
        ExpiryHour::after(T0, AttachmentTtl::DEFAULT).unwrap()
    }

    fn text(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn upload(data: &[u8], leaves: &[u32], cap: u8) -> Upload {
        Upload::prepare(
            data,
            FileKind::File,
            ClaimedMime::parse("text/plain").unwrap(),
            None,
            leaves,
            ReplicaCount::new(cap).unwrap(),
            expiry(),
        )
        .unwrap()
    }

    #[test]
    fn a_group_grown_past_the_read_limits_no_longer_fits() {
        let u = upload(b"notes", &(0..32).collect::<Vec<_>>(), 4);
        // 8 readers a copy, 16 reads: twice the group fits, more does not.
        assert!(u.fits(&(0..32).collect::<Vec<_>>()) && u.fits(&(100..164).collect::<Vec<_>>()) && u.fits(&[7]));
        assert!(!u.fits(&(0..65).collect::<Vec<_>>()));
        assert!(!u.fits(&[3, 3]), "a leaf counted twice");
    }

    #[test]
    fn replicas_and_read_limits_follow_the_recipients() {
        let data = text(200_000);
        // 1:1: one replica, read twice.
        let one = upload(&data, &[1], 4);
        assert_eq!((one.manifest.replicas.get(), one.reads.clone()), (1, vec![2]));
        // 10 devices, Standard cap 4: members 3, 3, 2, 2 in some order.
        let ten = upload(&data, &(0..10).collect::<Vec<_>>(), 4);
        let mut reads = ten.reads.clone();
        reads.sort_unstable();
        assert_eq!(reads, vec![4, 4, 8, 8]);
        // 1 000 devices on one replica: 2 048 reads.
        let crowd = upload(&data, &(0..1_000).collect::<Vec<_>>(), 1);
        assert_eq!((crowd.manifest.replicas.get(), crowd.reads.clone()), (1, vec![2_048]));
        // 1 025 devices on one replica would need 4 096.
        let err = Upload::prepare(
            &data,
            FileKind::File,
            ClaimedMime::parse("text/plain").unwrap(),
            None,
            &(0..1_025).collect::<Vec<_>>(),
            ReplicaCount::new(1).unwrap(),
            expiry(),
        )
        .unwrap_err();
        assert_eq!(err, AttachmentError::BadReplica);
    }

    #[test]
    fn pending_mixes_replicas_and_skips_done_chunks() {
        let data = text(300_000);
        let mut up = upload(&data, &[1, 2, 3], 4);
        let c = up.manifest.chunks.get();
        assert_eq!(c, 6);
        let all = up.pending().unwrap();
        assert_eq!(all.len(), 18);
        let mut sorted = all.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 18);
        up.mark_done(ReplicaIndex::new(2), ChunkIndex::new(5));
        up.mark_done(ReplicaIndex::new(0), ChunkIndex::new(0));
        let left = up.pending().unwrap();
        assert_eq!(left.len(), 16);
        assert!(!left.contains(&(ReplicaIndex::new(2), ChunkIndex::new(5))));
        assert!(!left.contains(&(ReplicaIndex::new(0), ChunkIndex::new(0))));
        // 18 chunks in replica order are one of 18! orders: two draws
        // equal by chance would be a broken shuffle.
        assert_ne!(up.pending().unwrap(), up.pending().unwrap());
    }

    #[test]
    fn records_round_trip_and_resume() {
        let data = text(130_000);
        let mut up = upload(&data, &[4, 9], 4);
        up.mark_done(ReplicaIndex::new(1), ChunkIndex::new(2));
        let bytes = up.encode();
        let back = Upload::decode(&bytes).unwrap();
        assert_eq!(back.encode().as_slice(), bytes.as_slice());
        assert_eq!(back.done.count(), 1);
        assert!(back.done.contains(back.slot(ReplicaIndex::new(1), ChunkIndex::new(2))));
        // The resumed record seals the same bytes as the first, with the
        // links computed again from the source.
        let links = up.take_links().unwrap();
        assert!(back.links.is_none());
        let again = back.links(&data).unwrap();
        let a = up.seal(&data, &links, ReplicaIndex::new(0), ChunkIndex::new(1)).unwrap();
        let b = back.seal(&data, &again, ReplicaIndex::new(0), ChunkIndex::new(1)).unwrap();
        assert_eq!((a.object_id, a.content.clone(), a.delete_cap_hash), (b.object_id, b.content, b.delete_cap_hash));

        let replica = Download::replica_of(&up.manifest, 9, &[4, 9]).unwrap();
        let manifest = Manifest::decode(&up.manifest.encode()).unwrap();
        let mut down = Download::new(manifest, replica).unwrap();
        let chunk = |i| up.seal(&data, &links, replica, ChunkIndex::new(i)).unwrap().content;
        assert_eq!(down.open(ChunkIndex::new(1), &chunk(1)).unwrap_err(), AttachmentError::BadIndex, "in order only");
        assert_eq!(down.open(ChunkIndex::new(0), &chunk(0)).unwrap().as_slice(), &data[..59_344]);
        assert_eq!(down.next_missing(), Some(ChunkIndex::new(1)));
        let bytes = down.encode();
        let mut back = Download::decode(&bytes).unwrap();
        assert_eq!(back.encode().as_slice(), bytes.as_slice());
        assert_eq!((back.replica, back.next_missing()), (replica, Some(ChunkIndex::new(1))));
        // The resumed download checks chunk 1 against the link chunk 0 held.
        assert_eq!(back.open(ChunkIndex::new(1), &chunk(1)).unwrap().as_slice(), &data[59_344..118_688]);
        assert_eq!(Upload::decode(&bytes).unwrap_err(), AttachmentError::Malformed);
        assert_eq!(Download::decode(&up.encode()).unwrap_err(), AttachmentError::Malformed);
    }

    #[test]
    fn hostile_download_records_are_refused() {
        let data = text(200_000);
        let mut up = upload(&data, &[1], 1);
        let links = up.take_links().unwrap();
        let mut down = Download::new(Manifest::decode(&up.manifest.encode()).unwrap(), ReplicaIndex::new(0)).unwrap();
        for i in 0..2 {
            down.open(ChunkIndex::new(i), &up.seal(&data, &links, ReplicaIndex::new(0), ChunkIndex::new(i)).unwrap().content).unwrap();
        }
        let good = down.encode().to_vec();
        let n = good.len();
        // Layout tail: replica, link (32), bitmap (1 byte for 4 chunks).
        let link_at = n - 1 - 32;
        // Before the first chunk the link must be the manifest's, after the
        // last it must be empty.
        let fresh = Download::new(Manifest::decode(&up.manifest.encode()).unwrap(), ReplicaIndex::new(0)).unwrap();
        let mut wrong_first = fresh.encode().to_vec();
        wrong_first[link_at] ^= 1;
        assert_eq!(Download::decode(&wrong_first).unwrap_err(), AttachmentError::Malformed);
        let mut full = good.clone();
        full[n - 1] = 0b1111;
        assert_eq!(Download::decode(&full).unwrap_err(), AttachmentError::Malformed, "complete with a link");
        full[link_at..link_at + 32].fill(0);
        assert!(Download::decode(&full).unwrap().is_complete());
        // Chunks 0 and 2 done, 1 missing: out of order.
        let mut gap = good.clone();
        gap[n - 1] = 0b101;
        assert_eq!(Download::decode(&gap).unwrap_err(), AttachmentError::Malformed);
        // No link.
        let mut short = good.clone();
        short.drain(link_at..link_at + 32);
        assert!(Download::decode(&short).is_err());
        let mut v9 = good.clone();
        v9[4] = 9;
        assert_eq!(Download::decode(&v9).unwrap_err(), AttachmentError::UnsupportedVersion);
        // Another format byte.
        let mut up2 = up.encode().to_vec();
        up2[4] = 2;
        assert_eq!(Upload::decode(&up2).unwrap_err(), AttachmentError::UnsupportedVersion);
    }

    #[test]
    fn hostile_records_are_refused() {
        let data = text(70_000);
        let mut up = upload(&data, &[1, 2], 4);
        up.mark_done(ReplicaIndex::new(0), ChunkIndex::new(0));
        let good = up.encode().to_vec();
        let n = good.len();
        let edit = |at: usize, value: u8| {
            let mut bad = good.clone();
            bad[at] = value;
            bad
        };
        // Unused bitmap bits (2 replicas × 2 chunks = 4 bits).
        assert_eq!(Upload::decode(&edit(n - 1, 0x11)).unwrap_err(), AttachmentError::Malformed);
        assert_eq!(Upload::decode(&edit(n - 1, 0x0f)).unwrap().done.count(), 4);
        // Read limits: not a power of two, above the Poste's limit, zero.
        let reads_at = n - 1 - 4;
        assert_eq!(Upload::decode(&edit(reads_at + 1, 3)).unwrap_err(), AttachmentError::Malformed);
        assert_eq!(Upload::decode(&edit(reads_at, 0x10)).unwrap_err(), AttachmentError::Malformed);
        let mut zero = good.clone();
        zero[reads_at..reads_at + 2].copy_from_slice(&[0, 0]);
        assert_eq!(Upload::decode(&zero).unwrap_err(), AttachmentError::Malformed);
        // Format, magic, truncation, trailing byte, manifest length.
        assert_eq!(Upload::decode(&edit(4, 2)).unwrap_err(), AttachmentError::UnsupportedVersion);
        assert_eq!(Upload::decode(&edit(0, b'X')).unwrap_err(), AttachmentError::Malformed);
        assert_eq!(Upload::decode(&good[..n - 1]).unwrap_err(), AttachmentError::Malformed);
        let mut long = good.clone();
        long.push(0);
        assert_eq!(Upload::decode(&long).unwrap_err(), AttachmentError::Malformed);
        assert!(Upload::decode(&edit(23, good[23] + 1)).is_err());
        // A download of a replica the manifest does not have.
        let manifest = Manifest::decode(&up.manifest.encode()).unwrap();
        let down = Download::new(manifest, ReplicaIndex::new(1)).unwrap().encode().to_vec();
        let mut bad = down.clone();
        // Replica, link, one bitmap byte.
        bad[down.len() - 34] = 2;
        assert_eq!(Download::decode(&bad).unwrap_err(), AttachmentError::BadReplica);
        let manifest = Manifest::decode(&up.manifest.encode()).unwrap();
        assert_eq!(Download::new(manifest, ReplicaIndex::new(2)).unwrap_err(), AttachmentError::BadReplica);
    }

    #[test]
    fn source_and_lifetime_checks() {
        let data = text(20_000);
        let up = upload(&data, &[1], 1);
        up.check_source(&data).unwrap();
        let mut other = data.clone();
        other[7] ^= 1;
        assert_eq!(up.check_source(&other).unwrap_err(), AttachmentError::HashMismatch);
        assert_eq!(up.check_source(&data[1..]).unwrap_err(), AttachmentError::HashMismatch);
        // Sealed at 2025-10-24T00:00Z for 7 days.
        let t0 = T0;
        assert_eq!(up.ttl_hours(t0).unwrap(), 168);
        assert_eq!(up.ttl_hours(t0 + 1).unwrap(), 167);
        assert_eq!(up.ttl_hours(t0 + 167 * HOUR_MS).unwrap(), 1);
        assert_eq!(up.ttl_hours(t0 + 167 * HOUR_MS + 1).unwrap_err(), AttachmentError::Expired);
        assert_eq!(up.delete_caps().unwrap().len(), 1);
    }

    #[test]
    fn finish_checks_every_chunk_and_the_length() {
        let data = text(20_000);
        let mut up = upload(&data, &[1], 1);
        let links = up.take_links().unwrap();
        let manifest = Manifest::decode(&up.manifest.encode()).unwrap();
        let mut down = Download::new(manifest, ReplicaIndex::new(0)).unwrap();
        assert_eq!(down.finish(&data).unwrap_err(), AttachmentError::ChunkCountMismatch);
        let chunk = up.seal(&data, &links, ReplicaIndex::new(0), ChunkIndex::new(0)).unwrap();
        down.open(ChunkIndex::new(0), &chunk.content).unwrap();
        assert!(down.is_complete());
        down.finish(&data).unwrap();
        assert_eq!(down.finish(&data[..19_999]).unwrap_err(), AttachmentError::HashMismatch);
    }
}

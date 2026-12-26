//! File transfers on the Poste request plane. Every chunk is a write-once
//! object paid with its own token (object-put to store, object-get to
//! read); the Poste sees object ids and read limits, never which file,
//! conversation or recipient they belong to.

use qxp_wire::body::{ErrorCode, ObjectPut, ObjectPutAck};
use qxp_wire::op;
use zeroize::Zeroizing;

use super::account::MAX_TOKENS_PER_DAY;
use super::messaging::is_transport;
use super::Client;
use crate::attachment::{classify, AttachmentError, ChunkIndex, Download, Links, SealedChunk, Upload};
use crate::model::{Alarm, FileKind, RenderDecision, RenderPolicy};
use crate::tokens::Context;
use crate::{CoreError, Result};

fn is_remote(e: &CoreError, code: ErrorCode) -> bool {
    matches!(e, CoreError::Remote(c) if *c == code as u16)
}

impl Client {
    /// Puts every chunk of `upload` the Poste has not acknowledged yet, all
    /// replicas mixed in a random order. A chunk is marked in `upload` as
    /// soon as its put is acknowledged, so after any error (network, quota,
    /// tokens) the same call with the same `data` carries on where it
    /// stopped; the caller keeps `upload.encode()` with the client state.
    ///
    /// # Errors
    /// `AuthFailed` when `data` is not the file of the manifest, `Invalid`
    /// once fewer than one hour of the manifest's lifetime is left, and any
    /// error of the Poste or the Guichet.
    pub async fn upload_chunks(&mut self, upload: &mut Upload, data: &[u8]) -> Result<()> {
        let links = match upload.take_links() {
            Some(links) => links,
            None => upload.links(data)?,
        };
        while self.put_next_chunk(upload, data, &links).await? {}
        Ok(())
    }

    /// Puts one chunk of `upload` not acknowledged yet, picked at random
    /// among them; `false` once there is none. `links` must come from
    /// `Upload::links` on `data`.
    pub(super) async fn put_next_chunk(&mut self, upload: &mut Upload, data: &[u8], links: &Links) -> Result<bool> {
        let pending = upload.pending()?;
        let Some(&(replica, index)) = pending.first() else {
            return Ok(false);
        };
        let ttl = upload.ttl_hours(self.now())?;
        let chunk = upload.seal(data, links, replica, index)?;
        self.ensure_token(Context::ObjectPut, pending.len()).await?;
        self.put_chunk(&chunk, ttl, upload.reads(replica)).await?;
        upload.mark_done(replica, index);
        Ok(true)
    }

    async fn put_chunk(&mut self, chunk: &SealedChunk, ttl_hours: u16, max_reads: u16) -> Result<()> {
        let class = chunk.class.object_class();
        let len = ObjectPut::encoded_len(class).ok_or(CoreError::TooLarge)?;
        let mut retried = false;
        loop {
            let token = self.take_token(Context::ObjectPut).await?;
            let mut body = vec![0u8; len];
            ObjectPut {
                id: chunk.object_id.as_bytes(),
                class,
                ttl_hours,
                max_reads,
                read_cap_hash: &chunk.read_cap_hash,
                delete_cap_hash: &chunk.delete_cap_hash,
                token: &token,
                content: &chunk.content,
            }
            .encode(&mut body)?;
            let reused = self.poste.is_some() && self.poste_reusable();
            let response = match self.poste_call_once(op::OBJECT_PUT, &body).await {
                Ok(r) => r,
                Err(e) if reused && !retried && is_transport(&e) => {
                    retried = true;
                    continue;
                }
                // The id derives from the file key, which only we hold:
                // the object is ours, from a put whose acknowledgement was
                // lost (before a retry or before a resumed upload).
                Err(e) if is_remote(&e, ErrorCode::Conflict) => return Ok(()),
                Err(e) => return Err(e),
            };
            if response.op != op::OBJECT_PUT_ACK || ObjectPutAck::decode(&response.body)?.id != *chunk.object_id.as_bytes() {
                return Err(CoreError::Invalid);
            }
            return Ok(());
        }
    }

    /// Fetches the next chunk of `download` (chunks come in order), checks
    /// it (from manifest version 3 against the link the previous chunk
    /// carried) and returns its plaintext; `None` once every chunk is in.
    /// The chunk is marked in `download` before it is returned, so the
    /// caller stores the plaintext and `download.encode()` together.
    ///
    /// A chunk that does not authenticate or match its link is counted and
    /// fetched once more (one read of its slack); a second failure raises
    /// `attachment-corrupt`. A chunk the Poste says it does not have is
    /// counted too.
    ///
    /// # Errors
    /// `Invalid` for an expired manifest, `AuthFailed` after the second
    /// bad copy, `Remote(NotFound)`, and any error of the Poste or the
    /// Guichet.
    pub async fn download_chunk(&mut self, download: &mut Download) -> Result<Option<(ChunkIndex, Zeroizing<Vec<u8>>)>> {
        let Some(index) = download.next_missing() else {
            return Ok(None);
        };
        if download.manifest().expired(self.now()) {
            return Err(AttachmentError::Expired.into());
        }
        let locator = download.manifest().locator(download.replica(), index)?;
        let left = (download.done().len() - download.done().count()) as usize;
        let mut refused = false;
        loop {
            self.ensure_token(Context::ObjectGet, left).await?;
            let (class, content) = match self.object_get(locator.object_id.as_bytes(), locator.read_cap.as_bytes()).await {
                Err(e) if is_remote(&e, ErrorCode::NotFound) => {
                    self.drops.attachment_chunks_missing += 1;
                    return Err(e);
                }
                other => other?,
            };
            let opened = if class == download.manifest().size_class().object_class() {
                download.open(index, &content)
            } else {
                Err(AttachmentError::BadChunkLength)
            };
            match opened {
                Ok(plain) => return Ok(Some((index, plain))),
                Err(_) if refused => {
                    self.drops.attachment_chunks_refused += 1;
                    self.alarm(Alarm::AttachmentCorrupt);
                    return Err(CoreError::AuthFailed);
                }
                Err(_) => {
                    self.drops.attachment_chunks_refused += 1;
                    refused = true;
                }
            }
        }
    }

    /// Checks the reassembled file of a complete download against the
    /// manifest; a mismatch (a sender that lied about the hash) raises
    /// `attachment-corrupt`.
    pub fn finish_download(&mut self, download: &Download, data: &[u8]) -> Result<()> {
        match download.finish(data) {
            Err(AttachmentError::HashMismatch) => {
                self.alarm(Alarm::AttachmentCorrupt);
                Err(CoreError::AuthFailed)
            }
            other => Ok(other?),
        }
    }

    /// [`Client::finish_download`] for a download streamed to the cache.
    pub fn finish_streamed_download(&mut self, download: &Download) -> Result<()> {
        Ok(download.finish_streamed()?)
    }

    /// How the UI may show a received file of `kind` (`classify`); a
    /// refusal is counted in `drops.attachments_refused`.
    pub fn render_decision(&mut self, kind: FileKind, data: &[u8]) -> RenderDecision {
        let decision = classify(kind, data);
        if decision.policy == RenderPolicy::Refused {
            self.drops.attachments_refused += 1;
        }
        decision
    }

    /// Deletes every chunk of `upload` the Poste still holds, with the
    /// delete capabilities only the sender has (cancel, delete for
    /// everyone). Returns how many were deleted.
    pub async fn delete_upload(&mut self, upload: &Upload) -> Result<usize> {
        let mut deleted = 0;
        for (id, cap) in upload.delete_caps()? {
            match self.object_delete(id.as_bytes(), cap.as_bytes()).await {
                Ok(()) => deleted += 1,
                // Never stored, read out or expired.
                Err(e) if is_remote(&e, ErrorCode::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(deleted)
    }

    /// Withdraws tokens of `context` for a transfer before it reaches the
    /// reserve, up to `wanted` above it (bounded by the daily wallet).
    /// Single operations (a join by link, a key package) take from the
    /// reserve without contacting the Guichet: spent by a transfer, they
    /// would fail until the background refill, minutes later.
    async fn ensure_token(&mut self, context: Context, wanted: usize) -> Result<()> {
        let reserve = self.config.low_water(context);
        let held = self.token_count(context);
        if held > reserve {
            return Ok(());
        }
        let today = self.today();
        let wanted = (reserve - held + wanted).clamp(1, MAX_TOKENS_PER_DAY) as u32;
        let refill = self.refill_tokens(context, today, wanted).await;
        if self.token_count(context) <= reserve {
            self.drops.transfers_held_for_reserve += 1;
            refill?;
            return Err(CoreError::NoToken);
        }
        // A refill cut short (burst guard) still left tokens; the next
        // call withdraws more.
        Ok(())
    }
}

//! Inclusion of our own deposits.
//! The acknowledgement is only a promise. A client watches its own
//! buckets, so its own items come back on the live feed with their pushed
//! paths, and that is the normal proof: nothing is asked for them. An
//! acknowledged deposit not seen on the feed within two checkpoint
//! intervals and the rotation window is proven on the Poste request
//! channel instead (`CHECKPOINT_GET`, then `PROOF_REQ`). The reply to an
//! invitation is the exception: it is sealed under the inviter's keys, in
//! a bucket the acceptor does not watch (watching it would tie the
//! acceptor's feed connection to the inviter's), so it is proven there as
//! soon as a checkpoint can cover it. Covered by a
//! signed checkpoint and absent from it, it was omitted (alarm, then
//! resent a bounded number of times). A deposit of an epoch rotated since
//! is proven against the latest verified checkpoint of that epoch. A proof
//! the Poste refuses (`NotFound`) or that no verified checkpoint covers
//! yet is not an omission: tried again, then counted
//! (`drops.ownUnprovable`) with the `feed-proof-refused` alarm when the
//! Poste refused.
//!
//! The request channel also proves the heads a feed connection verified
//! after its last anchor and never extended there (it closed first): no
//! later feed connection may name them.

use crate::model::Alarm;
use qxp_wire::body::{CheckpointGet, ErrorCode, Proof, ProofReq, PROOF_CONSISTENCY, PROOF_INCLUSION};
use qxp_wire::op;

use super::messaging::{is_transient, MAX_RESENDS};
use super::state::{DepositKind, PendingDeposit};
use super::Client;
use crate::checkpoint::{SignedCheckpoint, VerifiedCheckpoint};
use crate::feed::{GossipVerdict, Head, Need};
use crate::{kdf, merkle, CoreError, Result};

/// Maintenance passes an own deposit may fail to be proven (refused, or no
/// covering checkpoint yet) before it is given up and counted.
pub const MAX_OWN_PROOF_MISSES: u32 = 5;
/// Transit and processing time allowed on top of the checkpoint cadence
/// before an invitation reply is proven on the request channel.
const OWN_ITEM_MARGIN_MS: u64 = 1_000;

impl Client {
    /// The latest signed checkpoint, verified with the pinned key and
    /// compared with the head of our feed connection (a split view between
    /// the two channels is an alarm; another size is proven later).
    pub(crate) async fn latest_checkpoint(&mut self) -> Result<VerifiedCheckpoint> {
        let response = self.poste_call(op::CHECKPOINT_GET, &CheckpointGet::latest(self.config.feed_id).encode()).await?;
        if response.op != op::CHECKPOINT {
            return Err(CoreError::Invalid);
        }
        let cp = VerifiedCheckpoint::verify(&response.body, &self.keys.checkpoint)?;
        if cp.feed_id != self.config.feed_id {
            return Err(CoreError::BadSignature);
        }
        let head = Head {
            epoch: cp.epoch,
            tree_size: cp.tree_size,
            root: cp.root,
        };
        match self.verifier.compare_head(&head) {
            Err(CoreError::MerkleMismatch) => self.split_view_seen(),
            Ok(GossipVerdict::NeedsConsistencyProof) if cp.epoch == self.verifier.state().epoch => self.queue_feed_gossip(head),
            _ => {}
        }
        Ok(cp)
    }

    /// Takes the checkpoint of the request channel into the verified chain,
    /// with a consistency proof from our head on the same channel. Our own
    /// commit takes effect only past a verified checkpoint, and the feed
    /// pushes one to a client that receives nothing only every 15 min. The
    /// request channel made the deposit: asking it links nothing new.
    async fn adopt_checkpoint(&mut self, cp: &VerifiedCheckpoint) -> Result<()> {
        if !self.verifier.state().initialized || self.state.ext.feed_split_view {
            return Ok(());
        }
        if !self.witness_allows(cp) {
            // Not trusted yet: the next maintenance asks again.
            return Ok(());
        }
        let need = match self.verifier.on_verified_checkpoint_elsewhere(cp.clone()) {
            Ok(need) => need,
            Err(CoreError::MerkleMismatch) => {
                self.split_view_seen();
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        self.dirty = true;
        let Some(Need::Consistency { checkpoint, from_size }) = need else {
            return Ok(());
        };
        let request = ProofReq {
            kind: PROOF_CONSISTENCY,
            feed_id: checkpoint.feed_id,
            epoch: checkpoint.epoch,
            size_a: from_size,
            size_b: checkpoint.tree_size,
        };
        let response = self.poste_call(op::PROOF_REQ, &request.encode()).await?;
        if response.op != op::PROOF {
            return Err(CoreError::Invalid);
        }
        let proof = Proof::decode(&response.body)?;
        if proof.kind != PROOF_CONSISTENCY {
            return Err(CoreError::Invalid);
        }
        let hashes: Vec<[u8; 32]> = proof.hashes.iter().collect();
        match self.verifier.on_consistency(&checkpoint, from_size, &hashes) {
            Ok(_) => Ok(()),
            Err(CoreError::MerkleMismatch) => {
                self.split_view_seen();
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// `Ok(None)`: the Poste answered `NotFound` (it cannot or will not
    /// prove this position).
    async fn inclusion_proof(&mut self, cp: &SignedCheckpoint, index: u64) -> Result<Option<Vec<[u8; 32]>>> {
        let request = ProofReq {
            kind: PROOF_INCLUSION,
            feed_id: cp.feed_id,
            epoch: cp.epoch,
            size_a: index,
            size_b: cp.tree_size,
        };
        match self.poste_call(op::PROOF_REQ, &request.encode()).await {
            Ok(r) if r.op == op::PROOF => {
                let proof = Proof::decode(&r.body)?;
                if proof.kind != PROOF_INCLUSION {
                    return Err(CoreError::Invalid);
                }
                Ok(Some(proof.hashes.iter().collect()))
            }
            Ok(_) => Err(CoreError::Invalid),
            Err(CoreError::Remote(code)) if code == ErrorCode::NotFound as u16 => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// How long an acknowledged deposit may take to come back on the live
    /// feed: the checkpoint covering it is signed within an interval and
    /// sent at once with its path; the rotation window covers a deposit
    /// sealed at the end of a slot. A shorter wait sends clients of a
    /// loaded Poste to the request channel, where asking the proof of a
    /// deposit just made shows that its own item did not come back.
    fn own_item_wait_ms(&self) -> u64 {
        self.checkpoint_interval_ms.get().saturating_mul(2).saturating_add(self.slots.rotation_window_ms())
    }

    /// Maintenance step: proves on the request channel the acknowledged
    /// deposits the feed did not bring back in time and that the latest
    /// checkpoint covers (those of a rotated epoch against that epoch's).
    pub(crate) async fn inclusion_due(&mut self) -> Result<()> {
        let pending = &self.state.pending;
        self.own_proof_misses.retain(|id, _| pending.iter().any(|p| &p.id == id));
        self.acked_at.retain(|id, _| pending.iter().any(|p| &p.id == id && p.acked_seq.is_some()));
        let now = self.now();
        for p in self.state.pending.iter().filter(|p| p.acked_seq.is_some()) {
            // Acknowledged before a restart: its time starts now.
            self.acked_at.entry(p.id).or_insert(now);
        }
        let wait = self.own_item_wait_ms();
        let reply_wait = self.checkpoint_interval_ms.get().saturating_add(OWN_ITEM_MARGIN_MS);
        let replies: Vec<[u8; 16]> =
            self.state.pending.iter().filter(|p| matches!(p.kind, DepositKind::InviteReply)).map(|p| p.id).collect();
        let late: Vec<[u8; 16]> = self
            .acked_at
            .iter()
            .filter(|(id, at)| now.saturating_sub(**at) >= if replies.contains(id) { reply_wait } else { wait })
            .map(|(id, _)| *id)
            .collect();
        if late.is_empty() {
            return Ok(());
        }
        let cp = match self.latest_checkpoint().await {
            Ok(cp) => cp,
            Err(e) if is_transient(&e) => return Ok(()),
            Err(_) => {
                self.alarm(Alarm::FeedBadSignature);
                return Ok(());
            }
        };
        match self.adopt_checkpoint(&cp).await {
            Ok(()) => {}
            Err(e) if is_transient(&e) => return Ok(()),
            Err(e) => {
                self.feed_counts.rejected += 1;
                self.last_error = Some(format!("request channel checkpoint refused: {e}"));
            }
        }
        let end = cp.first_seq.saturating_add(cp.tree_size);
        let due: Vec<_> = self
            .state
            .pending
            .iter()
            .filter(|p| late.contains(&p.id))
            .filter_map(|p| p.acked_seq.filter(|s| *s < end).map(|s| (p.id, s, p.label, p.envelope.clone(), p.sends)))
            .collect();
        for (id, seq, label, envelope, sends) in due {
            // Our own commit normally takes effect when the feed releases
            // it: the Poste pushes a connection's items in sequence order,
            // so a peer's commit ordered first was handled before. Proven
            // here instead, it waits until nothing of ours below it waits
            // for a proof.
            let commit = self.state.pending.iter().any(|p| p.id == id && matches!(p.kind, DepositKind::Commit { .. }));
            if commit && self.verifier.verified_until() <= seq {
                continue;
            }
            // The checkpoint to prove against: the latest one, or for an
            // epoch rotated since, the latest verified one of that epoch.
            let against = if seq >= cp.first_seq {
                Some((*cp).clone())
            } else {
                self.verifier.covering_checkpoint(seq)
            };
            let Some(against) = against else {
                // No verified checkpoint of its epoch covers it (yet).
                self.own_proof_missed(id, false);
                continue;
            };
            let index = seq - against.first_seq;
            let proof = match self.inclusion_proof(&against, index).await {
                Ok(p) => p,
                Err(e) if is_transient(&e) => return Ok(()),
                Err(e) => return Err(e),
            };
            let Some(hashes) = proof else {
                // Refused: not proof of an omission (purged epoch, or a
                // Poste that will not prove); tried again, then counted.
                self.own_proof_missed(id, true);
                continue;
            };
            let included =
                merkle::verify_inclusion(&merkle::leaf_data(seq, &label, &envelope), index, against.tree_size, &against.root, &hashes)
                    .is_ok();
            self.own_proof_misses.remove(&id);
            if included {
                // Its item also comes on the feed (it is in our bucket), or
                // came and waits behind a deferred one: either copy, read as
                // a peer's, would be refused.
                self.verifier.note_handled(seq);
                self.state.retry.retain(|r| r.seq != seq);
                if let Some(pos) = self.state.pending.iter().position(|p| p.id == id) {
                    let pending = self.state.pending.remove(pos);
                    self.dirty = true;
                    self.on_own_included(pending, seq, against.time_ms)?;
                    self.send_reinvites().await;
                }
                continue;
            }
            // Acknowledged at this position, covered by a signed
            // checkpoint, and the Poste's proof does not hold it.
            self.alarm(Alarm::DepositOmitted);
            if sends > MAX_RESENDS {
                self.drop_own_unproven(id);
            } else {
                if let Some(p) = self.state.pending.iter_mut().find(|p| p.id == id) {
                    p.acked_seq = None;
                }
                self.acked_at.remove(&id);
                // Same id and token: the Poste answers idempotently.
                if !self.holds_receipt(id) {
                    let _ = self.send_deposit(id).await;
                }
            }
            self.dirty = true;
        }
        Ok(())
    }

    /// Maintenance step: proves each unanchored head of the verifier
    /// against the latest checkpoint (or, for a rotated epoch, the latest
    /// one we hold of it) on the request channel. A head that is not a
    /// prefix of it is a split view.
    pub(crate) async fn unanchored_due(&mut self) -> Result<()> {
        let heads: Vec<Head> = self.verifier.progress().unanchored.iter().copied().collect();
        if heads.is_empty() || self.state.ext.feed_split_view || !self.verifier.state().initialized {
            return Ok(());
        }
        let cp = match self.latest_checkpoint().await {
            Ok(cp) => cp,
            Err(e) if is_transient(&e) => return Ok(()),
            Err(_) => {
                self.alarm(Alarm::FeedBadSignature);
                return Ok(());
            }
        };
        for head in heads {
            let target = if head.epoch == cp.epoch {
                Some((cp.tree_size, cp.root))
            } else {
                self.verifier.progress().past.iter().find(|p| p.epoch == head.epoch).map(|p| (p.tree_size, p.root))
            };
            let checked = match target.filter(|(size, _)| *size >= head.tree_size) {
                // Nothing kept of its epoch to prove it against any more.
                None => Ok(()),
                Some((size, root)) if size == head.tree_size => {
                    if kdf::ct_eq(&root, &head.root) {
                        Ok(())
                    } else {
                        Err(CoreError::MerkleMismatch)
                    }
                }
                Some((size, root)) => self.prove_extends(&head, size, &root).await,
            };
            match checked {
                Ok(()) => {}
                Err(CoreError::MerkleMismatch) => self.split_view_seen(),
                Err(e) if is_transient(&e) => return Ok(()),
                Err(e) => {
                    self.last_error = Some(format!("unanchored head not proven: {e}"));
                    self.alarm(Alarm::FeedProofRefused);
                }
            }
            self.verifier.unanchored_settled(&head);
            self.dirty = true;
        }
        Ok(())
    }

    /// Proves on the request channel the checkpoints a feed connection
    /// showed with nothing it may name to prove them from: from an anchor
    /// below them, else from our head of their epoch. The items they cover
    /// are released only then. An anchor waiting below a checkpoint is
    /// proven first and the checkpoint from it in the next round.
    pub(crate) async fn unbased_due(&mut self) -> Result<()> {
        for _ in 0..crate::feed::UNBASED_KEPT {
            if self.now() < self.unbased_retry_at || self.state.ext.feed_split_view {
                return Ok(());
            }
            let due = match self.verifier.unbased_due() {
                Ok(due) => due,
                Err(CoreError::MerkleMismatch) => {
                    self.split_view_seen();
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if due.is_empty() {
                return Ok(());
            }
            self.prove_unbased(due).await?;
        }
        Ok(())
    }

    async fn prove_unbased(&mut self, due: Vec<Need>) -> Result<()> {
        for need in due {
            let Need::Consistency { checkpoint, from_size } = need;
            let request = ProofReq {
                kind: PROOF_CONSISTENCY,
                feed_id: checkpoint.feed_id,
                epoch: checkpoint.epoch,
                size_a: from_size.min(checkpoint.tree_size),
                size_b: from_size.max(checkpoint.tree_size),
            };
            let response = match self.poste_call(op::PROOF_REQ, &request.encode()).await {
                Ok(r) if r.op == op::PROOF => r,
                Ok(_) => return Err(CoreError::Invalid),
                Err(e) if is_transient(&e) => {
                    self.unbased_retry_at = self.now().saturating_add(super::feedconn::BACKOFF_BASE_MS);
                    return Ok(());
                }
                Err(CoreError::Remote(code)) if code == ErrorCode::NotFound as u16 && checkpoint.epoch < self.verifier.state().epoch => {
                    // A past epoch purged by retention (the Poste keeps no
                    // tree of it any more): what it covers stays unshown,
                    // counted as too old, as an item no kept checkpoint can
                    // prove. The current epoch is never purged.
                    self.verifier.forget_unbased(&checkpoint);
                    self.drops.too_old += 1;
                    continue;
                }
                Err(e) => {
                    // Not proven: what it covers stays unshown and comes
                    // again with the slot.
                    self.verifier.forget_unbased(&checkpoint);
                    self.last_error = Some(format!("feed checkpoint not proven: {e}"));
                    self.alarm(Alarm::FeedProofRefused);
                    continue;
                }
            };
            let proof = Proof::decode(&response.body)?;
            if proof.kind != PROOF_CONSISTENCY {
                return Err(CoreError::Invalid);
            }
            let hashes: Vec<[u8; 32]> = proof.hashes.iter().collect();
            match self.verifier.on_unbased_proof(&checkpoint, from_size, &hashes) {
                Ok(()) => {
                    self.feed_counts.verified += 1;
                    self.dirty = true;
                }
                Err(CoreError::MerkleMismatch) => self.split_view_seen(),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Consistency of `head` with the tree of its epoch at `size`, on the
    /// request channel.
    async fn prove_extends(&mut self, head: &Head, size: u64, root: &[u8; 32]) -> Result<()> {
        let request = ProofReq {
            kind: PROOF_CONSISTENCY,
            feed_id: self.config.feed_id,
            epoch: head.epoch,
            size_a: head.tree_size,
            size_b: size,
        };
        let response = self.poste_call(op::PROOF_REQ, &request.encode()).await?;
        if response.op != op::PROOF {
            return Err(CoreError::Invalid);
        }
        let proof = Proof::decode(&response.body)?;
        if proof.kind != PROOF_CONSISTENCY {
            return Err(CoreError::Invalid);
        }
        let hashes: Vec<[u8; 32]> = proof.hashes.iter().collect();
        merkle::verify_consistency(head.tree_size, &head.root, size, root, &hashes).map_err(|_| CoreError::MerkleMismatch)
    }

    /// One more failed attempt to prove an own deposit; after
    /// [`MAX_OWN_PROOF_MISSES`] it is dropped and counted (`refused`: the
    /// Poste answered `NotFound`, an alarm).
    fn own_proof_missed(&mut self, id: [u8; 16], refused: bool) {
        let misses = self.own_proof_misses.entry(id).or_insert(0);
        *misses += 1;
        if *misses < MAX_OWN_PROOF_MISSES {
            return;
        }
        if refused {
            self.alarm(Alarm::FeedProofRefused);
        }
        self.drop_own_unproven(id);
    }

    /// Gives up proving an own deposit: it stays `acked`, counted.
    fn drop_own_unproven(&mut self, id: [u8; 16]) {
        self.own_proof_misses.remove(&id);
        let before = self.state.pending.len();
        self.state.pending.retain(|p: &PendingDeposit| p.id != id);
        if self.state.pending.len() != before {
            self.drops.own_unprovable += 1;
            self.dirty = true;
        }
    }
}

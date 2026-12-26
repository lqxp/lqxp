//! Continuity of the feed epochs. A feed connection brings a client only
//! the slots it watches, so a client away across a rotation sees the final
//! checkpoint of the epoch it left only when one of its own items sits in
//! that epoch's tail. An operator could close the epoch early and start
//! the next one past positions no checkpoint covers; a deposit
//! acknowledged there would be gone with no proof of its omission.
//!
//! After every rotation (and once after start when an earlier version
//! crossed one unchecked) the client asks the Poste request channel for
//! the final checkpoints of the last `feed_epoch_window` epochs, and
//! nothing else: the request is the same
//! bytes for every client at a given epoch, away or not. Each final must
//! end exactly where the epoch after it starts, and the final of an epoch
//! we hold a head of must keep its start, not end before it and, at the
//! same size, have its root; anything else, or a final withheld, raises
//! `feed-epoch-gap`. What only a request naming the client's own past
//! could check is counted in `feedCounts.epochsUnchecked` instead: the
//! boundaries older than the window, and a head behind its final (a
//! consistency proof would name the head's size). The finals of the last
//! check are kept in the state: a later window showing another final of
//! one of their epochs is a split view. Each final must carry the witness
//! cosignatures the configuration requires (the independent witnesses'
//! threshold, or the server's own witness when it lists no independent
//! one). Every final is an anchor of the witnesses: a client online at
//! the rotation got its cosignatures on the feed (kept in the state until
//! the check, so a restart keeps them), and one checked at the last check
//! is kept in the state. A final whose cosignatures this client does not
//! hold (it was away) is counted unchecked; a catch-up connection, which
//! already shows the Poste the slots its client missed, asks once for
//! the cosignatures of the finals of the epoch window, the same request
//! from every catch-up client, never on a live connection or the request
//! channel. A final without enough cosignatures, then or at the
//! check, counts as withheld, so a final the operator forked after a
//! client's head needs the witnesses to agree. Nothing more is asked
//! until the
//! next rotation, whatever the reconnections, and at most once a UTC
//! day: under a feed rotating faster, the boundaries between two windows
//! are counted unchecked.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use qxp_wire::body::{CheckpointGet, ErrorCode, FeedCosignature, MAX_EPOCH_WINDOW};
use qxp_wire::op;

use super::maintenance::random_in;
use super::messaging::is_transient;
use super::transport::day_of;
use super::Client;
use crate::checkpoint::SignedCheckpoint;
use crate::model::Alarm;
use crate::{kdf, CoreError, Result};

/// At most one check a UTC day (from 00:00), by the time of the latest
/// checkpoint the Poste signed (see [`check_clock`]): every client follows
/// the same boundary, whatever its clock or time zone, and a feed that
/// rotates many times a day costs one check.
const DAY_MS: u64 = 24 * 3_600_000;

/// The time an epoch check is dated by, and whether it is the device's:
/// the signed checkpoint time, unless it is more than a day from the
/// device's UTC clock (a Poste freezing or rewinding its clock would
/// otherwise put the checks off), and never before the last check.
pub(super) fn check_clock(signed: Option<u64>, device: u64, last: u64) -> (u64, bool) {
    let (time, skewed) = match signed {
        Some(signed) if signed.abs_diff(device) > DAY_MS => (device, true),
        Some(signed) => (signed, false),
        None => (device, false),
    };
    (time.max(last), skewed)
}

/// What a verified final checkpoint says of its epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EpochFinal {
    epoch: u64,
    first_seq: u64,
    tree_size: u64,
    root: [u8; 32],
}

impl From<&SignedCheckpoint> for EpochFinal {
    fn from(cp: &SignedCheckpoint) -> Self {
        Self {
            epoch: cp.epoch,
            first_seq: cp.first_seq,
            tree_size: cp.tree_size,
            root: cp.root,
        }
    }
}

/// Whether `finals` shows every epoch of `cached` it holds as it was:
/// another final of the same epoch is a second view of it.
fn same_finals(cached: &[EpochFinal], finals: &BTreeMap<u64, SignedCheckpoint>) -> bool {
    cached.iter().all(|c| finals.get(&c.epoch).is_none_or(|f| EpochFinal::from(f) == *c))
}

impl Client {
    /// The UTC day of [`check_clock`]: that of the latest signed
    /// checkpoint, unless the Poste's clock and ours disagree by more than
    /// a day.
    #[must_use]
    pub fn signed_day(&self) -> u32 {
        let signed = self.verifier.state().last.as_ref().map(|cp| cp.time_ms);
        day_of(check_clock(signed, self.now(), 0).0)
    }

    /// When [`Self::epochs_due`] has something to do, for
    /// [`Self::next_maintenance_at`]. A check held back to the next UTC
    /// day wakes at the device's midnight, when the day can turn.
    pub(crate) fn epochs_due_at(&self, due: &mut impl FnMut(u64)) {
        let state = self.verifier.state();
        let checked = self.state.ext.feed_epochs_checked.unwrap_or(0);
        if !state.initialized || self.state.ext.feed_split_view || state.epoch <= checked {
            return;
        }
        let now = self.now();
        let last = self.state.ext.feed_epochs_clock_ms;
        let (clock, _) = check_clock(state.last.as_ref().map(|cp| cp.time_ms), now, last.unwrap_or(0));
        if last.is_some_and(|last| clock / DAY_MS <= last / DAY_MS) {
            due((now / DAY_MS + 1).saturating_mul(DAY_MS));
        } else if self.epochs_check_at == 0 {
            due(now);
        } else {
            due(self.epochs_check_at);
        }
    }

    /// Checks the epochs crossed since the last check, a random delay
    /// after the rotation is seen.
    pub(crate) async fn epochs_due(&mut self) -> Result<()> {
        let state = self.verifier.state();
        let (current, first_seq) = (state.epoch, state.first_seq);
        let checked = self.state.ext.feed_epochs_checked.unwrap_or(0);
        if !state.initialized || self.state.ext.feed_split_view || current <= checked {
            return Ok(());
        }
        let last = self.state.ext.feed_epochs_clock_ms;
        let (clock, skewed) = check_clock(state.last.as_ref().map(|cp| cp.time_ms), self.now(), last.unwrap_or(0));
        if last.is_some_and(|last| clock / DAY_MS <= last / DAY_MS) {
            return Ok(());
        }
        if self.state.ext.feed_epochs_checked.is_none() && self.verifier.progress().past.is_empty() {
            // No boundary crossed yet: a request now, mid-epoch, would only
            // tell the Poste that this client is new.
            self.state.ext.feed_epochs_checked = Some(current);
            self.dirty = true;
            return Ok(());
        }
        let now = self.now();
        if self.epochs_check_at == 0 {
            self.epochs_check_at = now.saturating_add(random_in(self.config.proof_delay_ms)).max(1);
        }
        if now < self.epochs_check_at {
            return Ok(());
        }
        match self.check_epochs(current, first_seq).await {
            Ok(true) => {}
            Ok(false) => self.epoch_gap(),
            Err(e) if is_transient(&e) => {
                self.epochs_check_at = now.saturating_add(super::feedconn::BACKOFF_BASE_MS);
                return Ok(());
            }
            Err(CoreError::MerkleMismatch) => self.split_view_seen(),
            Err(e @ CoreError::Remote(_)) => {
                self.last_error = Some(format!("final checkpoints refused: {e}"));
                self.epoch_gap();
            }
            Err(e) => {
                self.last_error = Some(format!("final checkpoint refused: {e}"));
                self.alarm(Alarm::FeedBadSignature);
            }
        }
        self.state.ext.feed_epochs_checked = Some(current);
        self.state.ext.feed_epochs_clock_ms = Some(clock);
        self.keep_final_cosignatures();
        if skewed {
            self.feed_counts.check_clock_skews += 1;
        }
        self.epochs_check_at = 0;
        self.dirty = true;
        Ok(())
    }

    fn epoch_gap(&mut self) {
        self.feed_counts.epoch_gaps += 1;
        self.alarm(Alarm::FeedEpochGap);
    }

    /// Whether every boundary from the oldest epoch not yet checked up to
    /// `current` (which starts at `first_seq`) holds.
    async fn check_epochs(&mut self, current: u64, first_seq: u64) -> Result<bool> {
        let window = u64::from(self.config.feed_epoch_window.clamp(1, MAX_EPOCH_WINDOW));
        let top = current - 1;
        let low = current.saturating_sub(window);
        let past: Vec<SignedCheckpoint> = self.verifier.progress().past.iter().filter(|p| p.epoch < current).cloned().collect();
        let from = past.iter().map(|p| p.epoch).min().unwrap_or(current).max(self.state.ext.feed_epochs_checked.unwrap_or(0));
        let mut finals = self.epoch_finals(top, window).await?;
        if !same_finals(self.state.ext.feed_epoch_finals.as_deref().unwrap_or_default(), &finals) {
            return Err(CoreError::MerkleMismatch);
        }
        // A final without enough witness cosignatures is taken as withheld;
        // one this client holds none for waits for its next catch-up.
        let pending = self.state.ext.feed_finals_unwitnessed.take().unwrap_or_default();
        let checked: Vec<EpochFinal> =
            self.state.ext.feed_epoch_finals.clone().unwrap_or_default().into_iter().filter(|f| !pending.contains(f)).collect();
        let mut unwitnessed = Vec::new();
        let mut waiting = Vec::new();
        for cp in finals.values() {
            let known = EpochFinal::from(cp);
            if checked.contains(&known) || self.cosigned(cp) {
                continue;
            }
            if self.cosignatures.contains_key(&(cp.epoch, cp.tree_size)) {
                unwitnessed.push(cp.epoch);
            } else {
                if !pending.contains(&known) {
                    self.feed_counts.epochs_unchecked += 1;
                }
                waiting.push(known);
            }
        }
        waiting.truncate(usize::from(MAX_EPOCH_WINDOW));
        self.state.ext.feed_finals_unwitnessed = (!waiting.is_empty()).then_some(waiting);
        if !unwitnessed.is_empty() {
            self.feed_counts.rejected += unwitnessed.len() as u64;
            self.last_error = Some(format!("final checkpoints of epochs {unwitnessed:?} without enough witness cosignatures"));
            finals.retain(|epoch, _| !unwitnessed.contains(epoch));
        }
        self.feed_counts.epochs_unchecked += low.saturating_sub(from);
        let held = (from.max(low)..=top).all(|e| finals.contains_key(&e));
        let contiguous = finals.iter().all(|(epoch, cp)| {
            let next = if epoch + 1 == current { Some(first_seq) } else { finals.get(&(epoch + 1)).map(|n| n.first_seq) };
            next.is_none_or(|next| cp.first_seq + cp.tree_size == next)
        });
        let mut extends = true;
        for head in past {
            let Some(last) = finals.get(&head.epoch) else { continue };
            if last.first_seq != head.first_seq || last.tree_size < head.tree_size {
                extends = false;
            } else if last.tree_size == head.tree_size {
                if !kdf::ct_eq(&last.root, &head.root) {
                    return Err(CoreError::MerkleMismatch);
                }
            } else if head.tree_size > 0 && head.epoch >= from {
                self.feed_counts.epochs_unchecked += 1;
            }
        }
        self.state.ext.feed_epoch_finals = Some(finals.values().map(EpochFinal::from).collect());
        Ok(held && contiguous && extends)
    }

    /// The answer to that request is in: every final counted unchecked of
    /// those epochs now has enough cosignatures, or is withheld.
    pub(crate) fn settle_unwitnessed_finals(&mut self, epochs: &std::ops::RangeInclusive<u64>) {
        let Some(pending) = self.state.ext.feed_finals_unwitnessed.take() else {
            return;
        };
        let (asked, later): (Vec<EpochFinal>, Vec<EpochFinal>) = pending.into_iter().partition(|f| epochs.contains(&f.epoch));
        let key_id = self.keys.checkpoint.key_id();
        let withheld: Vec<u64> = asked
            .iter()
            .filter(|f| {
                let cp = SignedCheckpoint { feed_id: self.config.feed_id, epoch: f.epoch, first_seq: f.first_seq, tree_size: f.tree_size, root: f.root, time_ms: 0, key_id, signature: Vec::new() };
                !self.cosigned(&cp)
            })
            .map(|f| f.epoch)
            .collect();
        self.state.ext.feed_finals_unwitnessed = (!later.is_empty()).then_some(later);
        self.dirty = true;
        if !withheld.is_empty() {
            self.feed_counts.rejected += withheld.len() as u64;
            self.last_error = Some(format!("final checkpoints of epochs {withheld:?} without enough witness cosignatures"));
            self.epoch_gap();
        }
    }

    /// The cosignatures kept in the state, back in the cache.
    pub(crate) fn load_final_cosignatures(&mut self) {
        use base64::Engine as _;
        let kept = self.state.ext.feed_final_cosignatures.clone().unwrap_or_default();
        for body in kept.iter().filter_map(|b| base64::engine::general_purpose::STANDARD.decode(b).ok()) {
            if let Ok(c) = FeedCosignature::decode(&body) {
                self.cosignatures.entry((c.epoch, c.tree_size)).or_default().push(body);
            }
        }
    }

    /// Keeps in the state the cosignatures of the largest cached head of
    /// each epoch not yet checked, at most [`MAX_EPOCH_WINDOW`] epochs.
    pub(crate) fn keep_final_cosignatures(&mut self) {
        use base64::Engine as _;
        let since = self.state.ext.feed_epochs_checked.unwrap_or(0);
        let mut largest: BTreeMap<u64, (u64, &Vec<Vec<u8>>)> = BTreeMap::new();
        for ((epoch, size), bodies) in self.cosignatures.range((since, 0)..) {
            largest.insert(*epoch, (*size, bodies));
        }
        let kept: Vec<String> = largest
            .values()
            .rev()
            .take(usize::from(MAX_EPOCH_WINDOW))
            .flat_map(|(_, bodies)| bodies.iter().map(|b| base64::engine::general_purpose::STANDARD.encode(b)))
            .collect();
        let kept = (!kept.is_empty()).then_some(kept);
        if self.state.ext.feed_final_cosignatures != kept {
            self.state.ext.feed_final_cosignatures = kept;
            self.dirty = true;
        }
    }

    /// The final checkpoints the Poste gives for the `window` epochs ending
    /// at `epoch`, verified, by epoch.
    async fn epoch_finals(&mut self, epoch: u64, window: u64) -> Result<BTreeMap<u64, SignedCheckpoint>> {
        let request = CheckpointGet {
            feed_id: self.config.feed_id,
            epoch,
            window: u8::try_from(window).map_err(|_| CoreError::Invalid)?,
        };
        let max = usize::try_from(window).map_err(|_| CoreError::Invalid)?;
        let answers = match self.poste_call_many(op::CHECKPOINT_GET, &request.encode(), max).await {
            // Nothing rotated in the window: every final asked is missing.
            Err(CoreError::Remote(code)) if code == ErrorCode::NotFound as u16 => Vec::new(),
            other => other?,
        };
        let lowest = epoch.saturating_sub(window - 1);
        let mut finals = BTreeMap::new();
        for answer in answers {
            if answer.op != op::CHECKPOINT {
                return Err(CoreError::Invalid);
            }
            let cp = SignedCheckpoint::verify(&answer.body, &self.keys.checkpoint)?;
            if cp.feed_id != self.config.feed_id || !(lowest..=epoch).contains(&cp.epoch) {
                return Err(CoreError::Invalid);
            }
            if finals.insert(cp.epoch, cp).is_some() {
                return Err(CoreError::Invalid);
            }
        }
        Ok(finals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn final_of(epoch: u64, tree_size: u64, root: u8) -> SignedCheckpoint {
        SignedCheckpoint {
            feed_id: 1,
            epoch,
            first_seq: 16 * epoch,
            tree_size,
            root: [root; 32],
            time_ms: 0,
            key_id: [0; 32],
            signature: Vec::new(),
        }
    }

    #[test]
    fn a_final_shown_again_must_be_the_one_cached() {
        let cached: Vec<EpochFinal> = [final_of(3, 16, 1), final_of(4, 16, 2)].iter().map(EpochFinal::from).collect();
        let window = |finals: Vec<SignedCheckpoint>| finals.into_iter().map(|f| (f.epoch, f)).collect::<BTreeMap<_, _>>();
        // The window moved on: epoch 3 left it, 5 came in.
        assert!(same_finals(&cached, &window(vec![final_of(4, 16, 2), final_of(5, 9, 3)])));
        assert!(same_finals(&[], &window(vec![final_of(4, 16, 2)])));
        // Epoch 4 again with another root, or another size.
        assert!(!same_finals(&cached, &window(vec![final_of(4, 16, 9), final_of(5, 9, 3)])));
        assert!(!same_finals(&cached, &window(vec![final_of(4, 15, 2)])));
    }

    /// Hourly steps over ten device days, from 00:30 UTC: the checks made,
    /// and how many were dated by the device clock.
    fn checks_over_ten_days(signed: impl Fn(u64) -> u64) -> (u64, u64) {
        let start = 20_000 * DAY_MS + 1_800_000;
        let (mut last, mut checks, mut skews) = (None::<u64>, 0, 0);
        for hour in 0..240 {
            let device = start + hour * 3_600_000;
            let (clock, skewed) = check_clock(Some(signed(device)), device, last.unwrap_or(0));
            if last.is_none_or(|last| clock / DAY_MS > last / DAY_MS) {
                last = Some(clock);
                checks += 1;
                skews += u64::from(skewed);
            }
        }
        (checks, skews)
    }

    #[test]
    fn a_frozen_or_rewound_poste_clock_does_not_put_the_checks_off() {
        let start = 20_000 * DAY_MS + 1_800_000;
        // Honest: one check a day on the signed time.
        assert_eq!(checks_over_ten_days(|device| device - 60_000), (10, 0));
        // Frozen at the start: after a day the device clock takes over.
        assert_eq!(checks_over_ten_days(|_| start), (10, 9));
        // Rewound by three days: the device clock throughout.
        assert_eq!(checks_over_ten_days(|device| device - 3 * DAY_MS), (10, 10));
        // Held 20 h back, within a day: one check per signed day, the
        // span of which covers eleven.
        assert_eq!(checks_over_ten_days(|device| device - 20 * 3_600_000), (11, 0));
        // A clock that goes back never dates a check before the last one.
        assert_eq!(check_clock(Some(start - 7_200_000), start, start), (start, false));
    }
}

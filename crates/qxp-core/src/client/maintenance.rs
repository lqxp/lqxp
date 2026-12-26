//! Background work of the client, run by the platform at regular intervals
//! ([`Client::maintenance`], every few seconds) whatever the feed does:
//!
//! * Token refills: the wallet keeps a standing reserve per
//!   context, large enough for a burst of deposits; a refill happens at a
//!   random time after the reserve is crossed, never inline before an
//!   anonymous operation, and tomorrow's tokens are fetched once a day at
//!   a random time. All due contexts share one Guichet connection. Sends
//!   spend the reserve and never wait for a refill unless it is empty.
//! * Pending deposits are sent again (never acknowledged after a network
//!   error, or queued without a token), with backoff and jitter. A deposit
//!   that waited for a token gets one only a random delay after the
//!   refill (the Guichet would otherwise see the refill just before the
//!   deposit).
//! * Heads reported by contacts that need a proof are checked
//!   at a random later time: a feed consistency proof (`PROOF_REQ`) or a
//!   log consistency proof from the Vitrine.

use crate::model::Alarm;
use qxp_wire::body::{Proof, ProofReq, PROOF_CONSISTENCY};
use qxp_wire::op;

use super::Client;
use crate::feed::{GossipVerdict, Head};
use crate::tokens::Context;
use crate::{kdf, merkle, CoreError, Result};

/// Gossip heads waiting for a proof, per kind.
pub const MAX_GOSSIP: usize = 16;
/// Attempts before a head that cannot be proven raises an alarm.
pub const GOSSIP_ATTEMPTS: u32 = 3;
/// Backoff of failed refills and deposit retries.
pub const RETRY_BASE_MS: u64 = 2_000;
pub const RETRY_MAX_MS: u64 = 5 * 60_000;
/// Bounds of the refill delay once the wallet is empty and an operation
/// waits.
pub const EMPTY_REFILL_MS: (u64, u64) = (15_000, 120_000);

pub(crate) fn random_in((lo, hi): (u64, u64)) -> u64 {
    if hi <= lo {
        return lo;
    }
    lo + kdf::random_below(hi - lo).unwrap_or((hi - lo) / 2)
}

/// Range of the random delay between a refill becoming needed and the
/// refill: the configured one, shortened when the wallet is empty.
#[must_use]
pub fn refill_window(config: &super::ClientConfig, empty: bool) -> (u64, u64) {
    let (lo, hi) = config.refill_delay_ms;
    if empty {
        (lo.min(EMPTY_REFILL_MS.0), hi.min(EMPTY_REFILL_MS.1))
    } else {
        (lo, hi)
    }
}

/// Exponential backoff with full jitter.
pub(crate) fn backoff(failures: u32) -> u64 {
    backoff_capped(failures, RETRY_MAX_MS)
}

/// [`backoff`] with its own cap (session rotations wait up to hours).
pub(crate) fn backoff_capped(failures: u32, max_ms: u64) -> u64 {
    let cap = RETRY_BASE_MS.saturating_mul(1 << failures.min(16)).min(max_ms);
    kdf::random_below(cap.max(1)).unwrap_or(cap / 2) + RETRY_BASE_MS / 2
}

impl Client {
    /// Schedules a background refill of `context` (`empty`: the wallet has
    /// none left, a shorter delay).
    pub(crate) fn schedule_refill(&mut self, context: Context, empty: bool) {
        let code = context.code();
        let at = self.now().saturating_add(random_in(refill_window(&self.config, empty)));
        let ext = &mut self.state.ext;
        match ext.refill_at.iter_mut().find(|(c, _)| *c == code) {
            // An earlier schedule stands; an empty wallet may bring it forward.
            Some((_, due)) => *due = (*due).min(at),
            None => ext.refill_at.push((code, at)),
        }
        self.dirty = true;
    }

    /// After a feed connection opens: background requests already due
    /// (overdue while offline) wait a fresh time drawn uniformly (CSPRNG)
    /// in the window after the rotation window, each its own. Run
    /// at once on reconnecting, the renewal of a profile or group image, a
    /// token refill, a backup write, a key transparency request, a lone
    /// receipt, a profile message or an epoch renewal ties that request,
    /// which the Poste or the Guichet can link to the account, to the new
    /// connection. Only due work moves: a time drawn here lies ahead and a
    /// later connection leaves it, so a device that reconnects often still
    /// runs it within two windows of being connected. Not moved (no
    /// delayed messages): messages and their retries, and the refill of an
    /// empty wallet that a message may wait for.
    pub(crate) fn defer_overdue(&mut self) {
        let window = self.slots.rotation_window_ms();
        if window == 0 {
            return;
        }
        let now = self.now();
        let draw = || now.saturating_add(window).saturating_add(kdf::random_below(window).unwrap_or(window / 2));
        let push = |at: &mut u64| {
            if *at <= now {
                *at = draw();
            }
        };
        let empty: Vec<u8> =
            Context::ALL.iter().filter(|c| c.per_device_day().is_none() && self.token_count(**c) == 0).map(|c| c.code()).collect();
        let due_groups: Vec<Vec<u8>> = self.state.groups.iter().filter(|g| g.self_update_due(now)).map(|g| g.group_id.clone()).collect();
        for group_id in due_groups {
            let retry = self.key_update_retry.entry(group_id).or_insert((0, 0));
            push(&mut retry.1);
        }
        let ext = &mut self.state.ext;
        // A new image (0) was never put: its manifest is not shown yet,
        // and the user asked for it.
        for own in [ext.avatar.as_mut(), ext.banner.as_mut(), ext.voice_hello.as_mut()].into_iter().flatten().filter(|o| o.renew_at_ms > 0) {
            push(&mut own.renew_at_ms);
        }
        ext.group_images.iter_mut().for_each(|c| push(&mut c.renew_at_ms));
        if let Some(b) = ext.backup.as_mut().filter(|b| b.due_at != 0) {
            push(&mut b.due_at);
        }
        for k in &mut ext.kt {
            push(&mut k.check_at);
            push(&mut k.devices_check_at);
            push(&mut k.peer_devices_check_at);
        }
        ext.revocations_out.iter_mut().for_each(|r| push(&mut r.send_at));
        push(&mut ext.revoked_check_at);
        // A report overdue when the network returns takes its whole delay
        // again, longer than the window.
        for r in ext.reports_out.iter_mut().filter(|r| r.send_at <= now) {
            r.send_at = now.saturating_add(random_in(super::reports::DELAY_MS));
        }
        ext.refill_at.iter_mut().filter(|(c, _)| !empty.contains(c)).for_each(|(_, at)| push(at));
        if ext.advance_at != 0 {
            push(&mut ext.advance_at);
        }
        for r in &mut ext.receipts {
            [r.due.as_mut(), r.delivered_due.as_mut()].into_iter().flatten().for_each(|d| push(&mut d.at_ms));
        }
        ext.profile_due.iter_mut().for_each(|(_, at)| push(at));
        ext.epoch_renewals.iter_mut().for_each(|r| push(&mut r.due_ms));
        self.dirty = true;
    }

    /// Makes one kind of background work overdue, as after a device was
    /// offline past its time (tests: the clock cannot jump). `what`:
    /// `refill`, `receipts`, `profile`, `self_update`, `send_at`, `flush`,
    /// `epochs`, `backup`, `kt` or `reports`. False when there is none of that kind.
    #[cfg(feature = "hostile")]
    pub fn overdue_now(&mut self, what: &str) -> bool {
        let ext = &mut self.state.ext;
        self.dirty = true;
        match what {
            "refill" => {
                ext.refill_at = Context::ALL.iter().map(|c| (c.code(), 1)).collect();
                (ext.advance_day, ext.advance_at) = (0, 1);
                true
            }
            "receipts" => {
                let due: Vec<_> = ext.receipts.iter_mut().flat_map(|r| [r.due.as_mut(), r.delivered_due.as_mut()]).flatten().collect();
                let any = !due.is_empty();
                due.into_iter().for_each(|d| d.at_ms = 1);
                any
            }
            "profile" => {
                ext.profile_due = self.state.contacts.iter().map(|c| (c.id.clone(), 1)).collect();
                !ext.profile_due.is_empty()
            }
            "self_update" => {
                self.state.groups.iter_mut().for_each(|g| (g.last_update_ms, g.msgs_since_update) = (0, 0));
                !self.state.groups.is_empty()
            }
            "send_at" => {
                ext.send_at.iter_mut().for_each(|(_, at)| *at = 1);
                !ext.send_at.is_empty()
            }
            "flush" => {
                ext.send_at.clear();
                ext.flush_at = 1;
                self.state.pending.iter().any(|p| p.acked_seq.is_none())
            }
            "epochs" => {
                ext.epoch_renewals.iter_mut().for_each(|r| r.due_ms = 1);
                !ext.epoch_renewals.is_empty()
            }
            "backup" => ext.backup.as_mut().map(|b| b.due_at = 1).is_some(),
            "reports" => {
                ext.reports_out.iter_mut().for_each(|r| r.send_at = 1);
                !ext.reports_out.is_empty()
            }
            "kt" => {
                ext.kt.iter_mut().for_each(|k| k.check_at = 1);
                !ext.kt.is_empty()
            }
            _ => false,
        }
    }

    /// Runs whatever background work is due; cheap when nothing is.
    pub async fn maintenance(&mut self) -> Result<()> {
        // Each piece of work is boxed: inline, the largest of them sets the
        // size of this future, which overflowed a 2 MiB stack in debug
        // builds once calls, files and groups all had work here.
        self.purge_expired();
        if self.state.session.is_none() {
            return Ok(());
        }
        Box::pin(self.expire_calls()).await;
        let recovery = Box::pin(self.recovery_status_due()).await;
        let refill = Box::pin(self.refill_due()).await;
        let shaped = Box::pin(self.shaped_due()).await;
        let flush = Box::pin(self.flush_due()).await;
        let gossip = Box::pin(self.gossip_due()).await;
        let backup = Box::pin(self.backup_due()).await;
        let kt = Box::pin(self.kt_due()).await.and(Box::pin(self.revocations_due()).await);
        let rejoin = match self.rejoin_targets() {
            Ok(()) => Box::pin(self.rejoin_due()).await,
            Err(e) => Err(e),
        };
        let household = Box::pin(self.household_due()).await;
        let history = Box::pin(self.history_due()).await;
        let badges = Box::pin(self.badges_due()).await;
        let inclusion = Box::pin(self.inclusion_due()).await;
        let retried = Box::pin(self.retry_due()).await;
        let unanchored = Box::pin(self.unanchored_due()).await;
        let unbased = Box::pin(self.unbased_due()).await;
        let epochs = Box::pin(self.epochs_due()).await;
        // After the inclusion check: it may have merged our commit.
        let held = Box::pin(self.release_held()).await;
        // An invitation that waited for the contact's new key.
        Box::pin(self.send_reinvites()).await;
        let receipts = Box::pin(self.receipts_due()).await;
        let profiles = Box::pin(self.profile_due()).await;
        // Received messages count toward the rhythm too; their update is
        // committed here rather than while the feed is read, so a Poste
        // write does not follow the receipt of a label at once.
        let groups: Vec<Vec<u8>> = self.state.groups.iter().map(|g| g.group_id.clone()).collect();
        for group_id in groups {
            Box::pin(self.self_update_if_due(&group_id)).await;
        }
        self.gap_due();
        let media = Box::pin(self.media_due()).await;
        self.expire_typing();
        self.confirm_group_commits(None);
        self.settle_ker_rooms();
        self.confirm_poll_actions(None);
        // Here rather than while the feed is read, as the updates above.
        let late = Box::pin(self.resend_late()).await;
        self.check_revocations();
        let objects = Box::pin(self.object_deletes_due()).await;
        let avatars = Box::pin(self.avatar_due()).await.and(Box::pin(self.avatars_due()).await).and(Box::pin(self.group_images_due()).await);
        let invitations = Box::pin(self.publish_pending_invitations()).await;
        let duties = Box::pin(self.group_duties()).await;
        let offers = Box::pin(self.join_group_offers()).await;
        let reports = Box::pin(self.reports_due()).await;
        recovery
            .and(refill)
            .and(shaped)
            .and(flush)
            .and(gossip)
            .and(backup)
            .and(kt)
            .and(rejoin)
            .and(household)
            .and(history)
            .and(badges)
            .and(inclusion)
            .and(unanchored)
            .and(unbased)
            .and(epochs)
            .and(retried)
            .and(held)
            .and(receipts)
            .and(media)
            .and(objects)
            .and(avatars)
            .and(profiles)
            .and(invitations)
            .and(duties)
            .and(offers)
            .and(reports)
            .and(late)
    }

    /// Earliest time at which [`Self::maintenance`] has something to do.
    /// Before it, a call sends nothing and changes nothing, so a platform
    /// may sleep until then instead of calling it on a fixed period. `None`
    /// when logged out. Mirrors the steps of [`Self::maintenance`] one by
    /// one: a step added there needs its deadline here.
    #[must_use]
    pub fn next_maintenance_at(&self) -> Option<u64> {
        self.state.session.as_ref()?;
        let now = self.now();
        let ext = &self.state.ext;
        let mut soonest = u64::MAX;
        let mut due = |at: u64| soonest = soonest.min(at);
        // Refills: a context below its low water and not scheduled yet,
        // the scheduled ones, tomorrow's tokens, and midnight (yesterday's
        // tokens stop counting, tomorrow's become due).
        for context in Context::ALL {
            let scheduled = ext.refill_at.iter().any(|(c, _)| *c == context.code());
            if !scheduled && (self.fixed_missed(context) || self.token_count(context) < self.config.low_water(context)) {
                due(now);
            }
        }
        ext.refill_at.iter().for_each(|(_, at)| due(*at));
        if ext.advance_at != 0 {
            due(ext.advance_at);
        } else if ext.advance_day != self.today() + 1 {
            due(now);
        }
        due((u64::from(self.today()) + 1).saturating_mul(86_400_000));
        // Shaped sends; an entry whose deposit is gone is dropped at once.
        for (id, at) in &ext.send_at {
            due(if self.state.pending.iter().any(|p| p.id == *id) { *at } else { now });
        }
        // Retried deposits. A head held by shaping makes the flush a no-op,
        // except that it clears the failure count.
        // A held receipt waits for our next message, not for a time.
        if let Some(head) = self.state.pending.iter().find(|p| p.acked_seq.is_none() && !self.holds_receipt(p.id) && self.waits_for_key(p).is_none()) {
            let held = ext.send_at.iter().any(|(id, at)| *id == head.id && *at > now);
            if !held || ext.flush_failures != 0 {
                due(ext.flush_at);
            }
        }
        if self.recovery_unknown() {
            due(self.recovery_retry.1);
        }
        if ext.gossip_at != 0 {
            due(ext.gossip_at);
        }
        if let Some(at) = self.backup_due_at() {
            due(at);
        }
        // Acknowledged deposits are proven at every call until included.
        if self.state.pending.iter().any(|p| p.acked_seq.is_some()) {
            due(now);
        }
        if !self.state.retry.is_empty() || !ext.deferred_commits.is_empty() {
            due(self.retry_backoff.1);
        } else if self.retry_backoff != (0, 0) {
            due(now);
        }
        // Held messages wait for our commit, checked at every call.
        if ext.held.iter().any(|m| self.may_write_to(&m.contact_id).is_ok()) {
            due(now);
        }
        if self.reinvites_due() {
            due(now);
        }
        for group in &self.state.groups {
            if self.is_blocked(&group.contact_id) || self.may_write_to(&group.contact_id).is_err() {
                continue;
            }
            let retry = self.key_update_retry.get(&group.group_id).map_or(0, |(_, at)| *at);
            due(group.self_update_due_at().max(retry));
        }
        // Withheld counters, and replaced epochs to drop.
        for gap in ext.counter_gaps.iter().filter(|g| !g.alarmed) {
            due(gap.since_ms.saturating_add(self.config.gap_alarm_ms));
        }
        if ext.counter_gaps.iter().any(|g| {
            g.alarmed && !self.state.groups.iter().any(|m| m.group_id == g.group_id && m.epochs.iter().any(|r| r.keys.epoch == g.epoch))
        }) {
            due(now);
        }
        let sealing = self.sealing_epochs();
        for g in &self.state.groups {
            for r in &g.epochs {
                if let Some(at) = r.replaced_ms.filter(|_| !sealing.iter().any(|(s, e)| *s == g.group_id && *e == r.keys.epoch)) {
                    due(at.saturating_add(super::messaging::OLD_EPOCH_TTL_MS));
                }
            }
        }
        if let Some(at) = self.messages.next_expiry() {
            due(at);
        }
        self.calls_due_at(&mut due);
        self.kt_due_at(&mut due);
        self.rejoin_due_at(&mut due);
        self.household_due_at(&mut due);
        self.history_due_at(&mut due);
        self.group_adds_due_at(&mut due);
        self.badges_due_at(&mut due);
        self.epochs_due_at(&mut due);
        // A group commit of ours waits for a checkpoint past it, and is
        // confirmed once covered; its Welcomes go out after.
        if self.held_groups.iter().any(|g| g.pending_seq.is_some() || (g.pending_welcome.is_some() && g.pending_seq.is_none())) {
            due(now);
        }
        // Secrets of past Kêr room epochs, erased at the latest then.
        self.held_groups.iter().filter_map(|g| g.device.erase_due_at()).for_each(&mut due);
        // Messages a commit overtook, to send again.
        if ext.ker_in_flight.iter().any(|f| f.late) {
            due(now);
        }
        let verified = self.verifier.verified_until();
        if ext.own_poll_actions.iter().any(|a| a.seq < verified.min(self.kept_from(a.conversation))) {
            due(now);
        }
        if !ext.feed_split_view && self.verifier.state().initialized && !self.verifier.progress().unanchored.is_empty() {
            due(now);
        }
        if !ext.feed_split_view && self.verifier.has_unbased() {
            due(self.unbased_retry_at.max(now));
        }
        for r in ext.receipts.iter().filter(|r| self.may_write_to(&r.conversation.to_text()).is_ok()) {
            if let Some(d) = &r.due {
                due(if ext.settings.read_receipts { d.at_ms } else { now });
            }
            // Where deposits are linked its time only ends the wait.
            if let Some(d) = r.delivered_due.as_ref().filter(|_| !self.config.deposits_linked) {
                due(d.at_ms);
            }
        }
        if !self.holds_profile() {
            ext.profile_due.iter().filter(|(c, _)| self.may_write_to(c).is_ok()).for_each(|(_, at)| due(*at));
        }
        self.media_due_at(&mut due);
        self.channel_due_at(&mut due);
        self.avatars_due_at(&mut due);
        self.group_images_due_at(&mut due);
        self.group_duties_at(&mut due);
        self.reports_due_at(&mut due);
        if ext.group_offers.iter().any(super::group_invites::offer_due) {
            due(now);
        }
        if let Some(ms) = self.next_typing_expiry_ms() {
            due(now.saturating_add(ms));
        }
        Some(soonest)
    }

    /// The first instant of the grid `last_ms + k * period_ms` (k >= 1) at
    /// which [`Self::maintenance`] has work, or the drawn time of a shaped
    /// send if that comes first: a platform that called it every
    /// `period_ms` since `last_ms` sends the same frames at the same
    /// times, except shaped deposits and lone receipts, and only wakes for
    /// the calls that matter.
    ///
    /// A shaped deposit leaves at its own time rather than at the next
    /// tick: the delay stays the one the shaping drew from its range, and
    /// the deposit no longer shares the grid's phase with the client's
    /// other requests (proofs, refills, retries), which would tie the
    /// deposits of one client together across connections.
    #[must_use]
    pub fn next_maintenance_tick(&self, last_ms: u64, period_ms: u64) -> Option<u64> {
        let due = self.next_maintenance_at()?;
        let period = period_ms.max(1);
        let k = due.saturating_sub(last_ms).div_ceil(period).max(1);
        let tick = last_ms.saturating_add(k.saturating_mul(period));
        let pending = &self.state.pending;
        let shaped = self.state.ext.send_at.iter().filter(|(id, _)| pending.iter().any(|p| p.id == *id)).map(|(_, at)| *at).min();
        // A lone receipt too leaves at the time drawn for it.
        let receipts = self.state.ext.receipts.iter().filter(|_| !self.config.deposits_linked);
        let receipts = receipts.flat_map(|r| [r.due, r.delivered_due]).flatten().map(|d| d.at_ms).min();
        Some(shaped.into_iter().chain(receipts).fold(tick, u64::min))
    }

    /// Replays the items a transient failure left. The feed replays them
    /// only before a newer verified item, and a peer's commit not applied
    /// means none of its later labels are watched: nothing newer may come.
    async fn retry_due(&mut self) -> Result<()> {
        if self.state.retry.is_empty() && self.state.ext.deferred_commits.is_empty() {
            self.retry_backoff = (0, 0);
            return Ok(());
        }
        let now = self.now();
        if now < self.retry_backoff.1 {
            return Ok(());
        }
        let replayed = self.on_verified(Vec::new()).await;
        if self.state.retry.is_empty() && self.state.ext.deferred_commits.is_empty() {
            self.retry_backoff = (0, 0);
        } else {
            let failures = self.retry_backoff.0.saturating_add(1);
            self.retry_backoff = (failures, now.saturating_add(backoff(failures)));
        }
        replayed
    }

    /// A counter skipped in a conversation and still missing after
    /// `gap_alarm_ms` is an item withheld from this client (the Poste
    /// chooses what each connection receives). Raised once per counter;
    /// raised gaps of an epoch no longer held are forgotten.
    pub(crate) fn gap_due(&mut self) {
        self.prune_epochs();
        let now = self.now();
        let mut due: Vec<Vec<u8>> = Vec::new();
        for g in &mut self.state.ext.counter_gaps {
            if !g.alarmed && now.saturating_sub(g.since_ms) >= self.config.gap_alarm_ms {
                g.alarmed = true;
                due.push(g.group_id.clone());
            }
        }
        let groups = &self.state.groups;
        let before = self.state.ext.counter_gaps.len();
        self.state.ext.counter_gaps.retain(|g| {
            !g.alarmed || groups.iter().any(|m| m.group_id == g.group_id && m.epochs.iter().any(|r| r.keys.epoch == g.epoch))
        });
        // One alarm per conversation, naming its contact.
        let mut contacts: Vec<String> = Vec::new();
        let mut unknown = false;
        for group_id in &due {
            match self.state.groups.iter().find(|g| &g.group_id == group_id).map(|g| g.contact_id.clone()) {
                Some(c) if !contacts.contains(&c) => contacts.push(c),
                Some(_) => {}
                None => unknown = true,
            }
        }
        for contact in &contacts {
            self.alarm_about(Alarm::MessageWithheld, contact);
        }
        if unknown {
            self.alarm(Alarm::MessageWithheld);
        }
        if !due.is_empty() || self.state.ext.counter_gaps.len() != before {
            self.dirty = true;
        }
    }

    /// Deposits the messages whose shaped send time has come.
    async fn shaped_due(&mut self) -> Result<()> {
        let now = self.now();
        let pending: Vec<[u8; 16]> = self.state.pending.iter().map(|p| p.id).collect();
        let before = self.state.ext.send_at.len();
        self.state.ext.send_at.retain(|(id, _)| pending.contains(id));
        let due: Vec<[u8; 16]> = self.state.ext.send_at.iter().filter(|(_, at)| *at <= now).map(|(id, _)| *id).collect();
        if due.is_empty() {
            if self.state.ext.send_at.len() != before {
                self.dirty = true;
            }
            return Ok(());
        }
        self.state.ext.send_at.retain(|(id, _)| !due.contains(id));
        self.dirty = true;
        // In order with everything queued before them.
        if let Err(e) = self.flush_pending().await {
            if !super::messaging::is_transient(&e) {
                return Err(e);
            }
            // Left pending: the regular flush retries with backoff.
            let retry = now.saturating_add(RETRY_BASE_MS);
            if self.state.ext.flush_at < retry {
                self.state.ext.flush_at = retry;
            }
        }
        Ok(())
    }

    async fn refill_due(&mut self) -> Result<()> {
        let now = self.now();
        let today = self.today();
        for context in Context::ALL {
            let scheduled = self.state.ext.refill_at.iter().any(|(c, _)| *c == context.code());
            if !scheduled && self.fixed_missed(context) {
                self.schedule_refill(context, true);
            } else if !scheduled && self.token_count(context) < self.config.low_water(context) {
                self.schedule_refill(context, self.token_count(context) == 0);
            }
        }
        if self.state.ext.advance_day != today + 1 && self.state.ext.advance_at == 0 {
            // Tomorrow's tokens, once a day at a random time of the day.
            self.state.ext.advance_at = now.saturating_add(random_in((60_000, 12 * 3_600_000)));
            self.dirty = true;
        }
        let mut wanted: Vec<(Context, u32)> = self
            .state
            .ext
            .refill_at
            .iter()
            .filter(|(_, at)| *at <= now)
            .filter_map(|(c, _)| Context::from_code(*c))
            .map(|c| (c, today))
            .collect();
        let advance = self.state.ext.advance_at != 0 && self.state.ext.advance_at <= now;
        if advance {
            wanted.extend(Context::ALL.iter().map(|c| (*c, today + 1)));
        }
        if wanted.is_empty() {
            return Ok(());
        }
        match self.refill_many(&wanted).await {
            Ok(_) => {
                let ext = &mut self.state.ext;
                ext.refill_at.retain(|(c, _)| !wanted.iter().any(|(w, d)| w.code() == *c && *d == today));
                if advance {
                    ext.advance_day = today + 1;
                    ext.advance_at = 0;
                }
                ext.refill_failures = 0;
                // Deposits that waited for a token wait a random delay more:
                // the others already hold theirs and are not held back.
                if self.state.pending.iter().any(|p| p.acked_seq.is_none() && p.token.is_empty()) {
                    let ext = &mut self.state.ext;
                    ext.flush_at = ext.flush_at.max(now.saturating_add(random_in(self.config.flush_delay_ms)));
                }
                self.dirty = true;
                Ok(())
            }
            Err(e) => {
                let ext = &mut self.state.ext;
                ext.refill_failures = ext.refill_failures.saturating_add(1);
                let at = now.saturating_add(backoff(ext.refill_failures));
                for (_, due) in ext.refill_at.iter_mut().filter(|(_, d)| *d <= now) {
                    *due = at;
                }
                if advance {
                    ext.advance_at = at;
                }
                self.dirty = true;
                Err(e)
            }
        }
    }

    async fn flush_due(&mut self) -> Result<()> {
        let now = self.now();
        let waiting = self.state.pending.iter().any(|p| p.acked_seq.is_none() && !self.holds_receipt(p.id) && self.waits_for_key(p).is_none());
        if !waiting || now < self.state.ext.flush_at {
            return Ok(());
        }
        match self.flush_pending().await {
            Ok(()) => {
                self.state.ext.flush_failures = 0;
                Ok(())
            }
            Err(e) => {
                let ext = &mut self.state.ext;
                ext.flush_failures = ext.flush_failures.saturating_add(1);
                ext.flush_at = now.saturating_add(backoff(ext.flush_failures));
                self.dirty = true;
                Err(e)
            }
        }
    }

    // ---- gossip ----------------------------------------------------

    /// A contact's feed head that needs a consistency proof.
    pub(crate) fn queue_feed_gossip(&mut self, head: Head) {
        let ext = &mut self.state.ext;
        if ext.feed_gossip.iter().any(|(h, _)| *h == head) {
            return;
        }
        if ext.feed_gossip.len() >= MAX_GOSSIP {
            ext.feed_gossip.remove(0);
        }
        ext.feed_gossip.push((head, 0));
        self.schedule_gossip();
    }

    /// A contact's log head that needs a consistency proof.
    pub(crate) fn queue_log_gossip(&mut self, size: u64, root: [u8; 32]) {
        let ext = &mut self.state.ext;
        if ext.log_gossip.iter().any(|(s, r, _)| *s == size && *r == root) {
            return;
        }
        if ext.log_gossip.len() >= MAX_GOSSIP {
            ext.log_gossip.remove(0);
        }
        ext.log_gossip.push((size, root, 0));
        self.schedule_gossip();
    }

    fn schedule_gossip(&mut self) {
        if self.state.ext.gossip_at == 0 {
            self.state.ext.gossip_at = self.now().saturating_add(random_in(self.config.proof_delay_ms)).max(1);
        }
        self.dirty = true;
    }

    async fn gossip_due(&mut self) -> Result<()> {
        let now = self.now();
        if self.state.ext.gossip_at == 0 || now < self.state.ext.gossip_at {
            return Ok(());
        }
        self.state.ext.gossip_at = 0;
        self.dirty = true;
        let feed = std::mem::take(&mut self.state.ext.feed_gossip);
        for (head, attempts) in feed {
            match self.prove_feed_head(&head).await {
                Ok(()) => {}
                Err(CoreError::MerkleMismatch) => self.split_view_seen(),
                Err(_) if attempts + 1 >= GOSSIP_ATTEMPTS => {
                    // The Poste refuses to prove a head a contact verified.
                    self.alarm(Alarm::FeedProofRefused);
                }
                Err(_) => self.state.ext.feed_gossip.push((head, attempts + 1)),
            }
        }
        let log = std::mem::take(&mut self.state.ext.log_gossip);
        for (size, root, attempts) in log {
            match self.prove_log_head(size, &root).await {
                Ok(()) => {}
                Err(CoreError::MerkleMismatch) => self.alarm(Alarm::TransparencyLogSplitView),
                Err(_) if attempts + 1 >= GOSSIP_ATTEMPTS => self.alarm(Alarm::TransparencyLogProofRefused),
                Err(_) => self.state.ext.log_gossip.push((size, root, attempts + 1)),
            }
        }
        if !self.state.ext.feed_gossip.is_empty() || !self.state.ext.log_gossip.is_empty() {
            self.schedule_gossip();
        }
        Ok(())
    }

    /// Verifies that a contact's feed head and ours are two sizes of one
    /// tree, with a consistency proof from the Poste. A head of another
    /// epoch is dropped (each epoch is its own tree).
    async fn prove_feed_head(&mut self, theirs: &Head) -> Result<()> {
        match self.verifier.compare_head(theirs) {
            Ok(GossipVerdict::Same) => return Ok(()),
            Err(e) => return Err(e),
            Ok(GossipVerdict::NeedsConsistencyProof) => {}
        }
        let Some(ours) = self.verifier.state().last.clone() else {
            return Ok(());
        };
        if ours.epoch != theirs.epoch || theirs.tree_size == 0 || ours.tree_size == 0 {
            return Ok(());
        }
        let (small, large) = if theirs.tree_size < ours.tree_size {
            ((theirs.tree_size, theirs.root), (ours.tree_size, ours.root))
        } else {
            ((ours.tree_size, ours.root), (theirs.tree_size, theirs.root))
        };
        let request = ProofReq {
            kind: PROOF_CONSISTENCY,
            feed_id: self.config.feed_id,
            epoch: ours.epoch,
            size_a: small.0,
            size_b: large.0,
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
        merkle::verify_consistency(small.0, &small.1, large.0, &large.1, &hashes)
    }

    /// Verifies that a contact's log head and our view are two sizes of
    /// one log (Vitrine consistency proof after a fresh sync).
    async fn prove_log_head(&mut self, size: u64, root: &[u8; 32]) -> Result<()> {
        Box::pin(self.sync_log()).await?;
        let ours = self.state.ext.log.size();
        let our_root = self.state.ext.log.range.root();
        if size == 0 || ours == 0 {
            return Ok(());
        }
        if size == ours {
            return if kdf::ct_eq(root, &our_root) { Ok(()) } else { Err(CoreError::MerkleMismatch) };
        }
        let proof = if size < ours {
            Box::pin(self.log_consistency(size, ours)).await?
        } else {
            Box::pin(self.log_consistency(ours, size)).await?
        };
        if size < ours {
            self.state
                .ext
                .log
                .check_prefix(size, root, &proof)
                .map_err(|_| CoreError::MerkleMismatch)
        } else {
            let hashes = crate::translog::decode_proof(&proof)?;
            merkle::verify_consistency(ours, &our_root, size, root, &hashes)
        }
    }
}

//! The household's live transport:
//! every household MLS message (the commits that add or revoke a device,
//! the device list, the chat flags, the enrolment of a new device into the
//! conversations) rides one feed parcel under a label of the household
//! epoch ([`crate::household::post`]), deposited like any other envelope
//! and watched on the same feed connections, slot by slot. The Poste sees
//! anonymous 4 096-byte deposits under labels it cannot tell from a
//! conversation's; it learns nothing of devices.
//!
//! Maintenance watches the current epoch's labels and processes what
//! arrives in feed order. A commit that starts a new epoch lowers the
//! watch floor to its slot, so a catch-up fetches what the other devices
//! wrote in the new epoch while this one was offline. A device removed by
//! a commit forgets the household. What the group refuses (an older
//! epoch, a member that is not an authority adding or removing a device,
//! a sender that is no member) changes nothing and is counted.
//!
//! Enrolment of a new device into the 1:1 conversations, as household
//! messages: the authority device offers the conversations; the new
//! device asks for a leaf key in those it does not hold; the authority
//! certifies them; the new device sends one KeyPackage per conversation;
//! the authority adds it to each conversation at a random time of its own
//! (`client::household_groups`) and sends, for a 1:1, the
//! key-transparency state, then the Welcome as a bundle, then the chat
//! flags; the new device joins. A change of the chat flags on any device
//! is sent to the others at the next maintenance.

use std::collections::VecDeque;

use super::state::HouseholdDevice;
use super::maintenance::random_in;
use super::Client;
use crate::bundle::{self, BundleKind};
use crate::household::enrol::Payload;
use crate::household::group::{DeviceGroup, DeviceLeaf, GroupEvent};
use crate::household::post::Mailbox;
use crate::household::sync::SyncMessage;
use crate::{kdf, CoreError, Result};

/// Feed positions of household parcels already processed, so a catch-up's
/// second copy is skipped.
const SEEN_KEPT: usize = 1_024;

/// A session's next rotation is drawn uniformly (CSPRNG) between a
/// quarter and a half of its remaining lifetime, and never later than
/// this long before its expiry while that moment is still ahead.
/// Every session-owning device rotates: the household's authority (which
/// then shares the session), or a device whose session is its own — a
/// single-device account has no household and used to be logged out at
/// the expiry. The random time keeps a rotation from being an observable
/// pattern, and from following a connection.
const SESSION_EXPIRY_MARGIN_MS: u64 = 28 * 86_400_000;
/// Two rotations of one session are at most this far apart:
/// a quietly stolen seed stops working about as fast as it did before
/// the session slid for a year.
const SESSION_MAX_INTERVAL_MS: u64 = 31 * 86_400_000;
/// A rotation that failed on the network is tried again after this
/// random wait; any other error backs off, and only the
/// Guichet's refusal logs the device out.
const SESSION_RETRY_MS: (u64, u64) = (2_000, 30_000);
/// Only the first transport failures of a rotation retry that fast;
/// repeated ones back off like any other error, and only a successful
/// rotation resets the count.
const SESSION_FAST_RETRIES: u32 = 3;
/// Cap of the backoff of a rotation that keeps failing for another
/// reason than the transport.
const SESSION_BACKOFF_MAX_MS: u64 = 4 * 3_600_000;

/// Bounds of the next rotation of a session expiring at `expires_ms`,
/// seen at `now`. A session close to its expiry rotates sooner, always
/// strictly before it; one already expired rotates at once (the Guichet
/// then refuses it and the device logs in again).
fn rotation_window(now: u64, expires_ms: u64) -> (u64, u64) {
    let remaining = expires_ms.saturating_sub(now);
    let hi = now.saturating_add((remaining / 2).min(SESSION_MAX_INTERVAL_MS));
    // A quarter of what is left, at most half of the upper bound: the
    // 31-day cap must not collapse the draw onto a single instant.
    let lo = now.saturating_add((remaining / 4).min((hi - now) / 2));
    // The margin rules long sessions only: on a short one it would fall
    // below the quarter and collapse the draw onto a single instant, an
    // observable pattern, so the fraction alone rules there.
    let margin = expires_ms.saturating_sub(SESSION_EXPIRY_MARGIN_MS);
    (lo, if margin >= lo { hi.min(margin) } else { hi })
}

/// What the device of the account owes the other devices about the
/// household's Guichet session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SessionDue {
    /// Sent to a new device.
    Share,
    /// Rotated, then sent to the devices that stay: a revoked device's
    /// copy is refused by the Guichet from then on.
    Rotate,
}

/// The household transport of one device (memory only: a restart watches
/// again from the saved group).
#[derive(Default)]
pub struct HouseholdLive {
    mailbox: Mailbox,
    /// The current epoch's labels are watched.
    watched: bool,
    seen: VecDeque<u64>,
    /// Key-transparency state of the conversations being joined, until
    /// their Welcomes come.
    transparency: Option<Vec<u8>>,
    /// The chat flags changed since they were last sent.
    pub(super) flags_changed: bool,
    /// The history transfer being uploaded.
    pub(super) uploading: Option<super::household_history::Uploading>,
}

impl Client {
    /// This device holds the account's identity key, which certified the
    /// household.
    pub(crate) fn household_authority(&self) -> bool {
        let Some(seat) = &self.state.ext.household_seat else {
            return false;
        };
        self.identity_public().is_ok_and(|ik| kdf::ct_eq(&ik, &seat.identity_key))
    }

    /// Deposits one household MLS message of `group` for the other devices,
    /// under the label of the epoch it was written in.
    pub(crate) async fn household_post(&mut self, group: &DeviceGroup, mls: &[u8]) -> Result<()> {
        let keys = self.household_live.mailbox.keys(group, &self.provider)?;
        let now = self.now();
        let parcel = Mailbox::wrap_in(self, keys, group, mls, now).await?;
        self.post_parcel(&parcel).await
    }

    pub(super) async fn household_send(&mut self, group: &mut DeviceGroup, leaf: &DeviceLeaf, data: &[u8]) -> Result<()> {
        let mls = group.encrypt(&self.provider, leaf, data)?;
        self.dirty = true;
        self.household_post(group, &mls).await
    }

    /// Device of the account, after a commit: the device list to every
    /// device, and to a new one the conversations it may join.
    pub(crate) async fn household_announce(&mut self, group: &mut DeviceGroup, leaf: &DeviceLeaf, offer: bool) -> Result<()> {
        let devices = self.state.ext.household_devices.iter().map(|d| (d.key_hash, d.name.clone())).collect();
        self.household_send(group, leaf, &SyncMessage::Devices(devices).encode()?).await?;
        if offer {
            let batches = self.household_offer()?;
            for batch in batches {
                self.household_send(group, leaf, &batch).await?;
            }
        }
        self.household_live.watched = false;
        Ok(())
    }

    /// When [`Self::household_due`] has work: labels not watched yet, or a
    /// household parcel waiting.
    pub(super) fn household_due_at(&self, due: &mut impl FnMut(u64)) {
        if self.owns_session_rotation() {
            let at = self.state.ext.session_rotate_at;
            // Not scheduled yet (a fresh login): plan it at the next run.
            due(if at == 0 { self.now() } else { at });
        }
        if self.state.ext.household_seat.is_none() {
            if self.state.ext.session_due.is_some() {
                due(self.now());
            }
            return;
        }
        if let Some(at) = self.state.ext.latest_again_ms {
            due(self.now().saturating_add(at.saturating_sub(self.entries_now_ms())));
        }
        let live = &self.household_live;
        if !live.watched || live.flags_changed || self.latest_owed() || self.state.ext.session_due.is_some() || self.parcels.iter().any(|p| live.mailbox.knows(&p.label)) {
            due(self.now());
        }
    }

    /// Maintenance step: watches the household's labels and processes the
    /// household parcels received, in feed order.
    pub(super) async fn household_due(&mut self) -> Result<()> {
        self.session_rotation_due();
        if self.state.ext.household_seat.is_none() {
            return self.own_session_rotation().await;
        }
        let mut due = false;
        self.household_due_at(&mut |_| due = true);
        let now = self.now();
        let ext = &self.state.ext;
        due |= ext.household_seat.is_some()
            && (!ext.group_invites_due.is_empty() || ext.group_adds.iter().any(|a| a.due_ms <= now) || ext.group_invites_in.iter().any(|i| i.due_ms <= now));
        if !due {
            return Ok(());
        }
        let Some((mut group, leaf)) = self.load_household()? else {
            return Ok(());
        };
        self.household_watch(&group)?;
        let live = &self.household_live;
        let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.parcels).into_iter().partition(|p| live.mailbox.knows(&p.label));
        self.parcels = rest;
        let mut result = Ok(());
        for parcel in mine {
            if self.household_live.seen.contains(&parcel.seq) {
                continue;
            }
            if self.household_live.seen.len() >= SEEN_KEPT {
                self.household_live.seen.pop_front();
            }
            self.household_live.seen.push_back(parcel.seq);
            let mut mailbox = std::mem::take(&mut self.household_live.mailbox);
            let now = self.now();
            let opened = mailbox.unwrap(self, &parcel.label, &parcel.payload, now).await;
            self.household_live.mailbox = mailbox;
            let (sender, mls) = match opened {
                Ok(opened) => opened,
                Err(e) => {
                    self.household_refused(&e);
                    continue;
                }
            };
            // Our own deposit, read back.
            if sender == group.own_leaf() {
                continue;
            }
            let event = match group.process(&self.provider, &mls, self.today()) {
                Ok(event) => event,
                Err(e) => {
                    self.household_refused(&format!("{e:?}"));
                    continue;
                }
            };
            self.dirty = true;
            match event {
                GroupEvent::Application { sender_leaf, owner, data } => {
                    let seat_key = self.state.ext.household_seat.as_ref().map(|s| s.identity_key);
                    if sender_leaf != sender || seat_key.is_none_or(|k| !kdf::ct_eq(&k, &owner)) {
                        self.household_refused(&"sender");
                        continue;
                    }
                    if let Err(e) = Box::pin(self.household_apply(&mut group, &leaf, sender_leaf, &data)).await {
                        self.last_error = Some(format!("household message: {e:?}"));
                        result = result.and(Err(e));
                    }
                }
                GroupEvent::CommitMerged { removed_self: true, .. } => {
                    self.household_left();
                    return result;
                }
                GroupEvent::CommitMerged { .. } => {
                    self.save_household(&group);
                    self.household_reconcile(&group);
                    // What the others wrote in the new epoch since this
                    // slot is fetched again by a catch-up.
                    let slot = crate::label::full_slot(crate::label::label_slot(&parcel.label), self.slot_now());
                    let floor = self.state.ext.watch_from_slot.map_or(slot, |f| f.min(slot));
                    self.state.ext.watch_from_slot = Some(floor);
                    self.household_watch(&group)?;
                }
                GroupEvent::ProposalQueued { .. } => {}
            }
        }
        if self.household_live.flags_changed {
            self.household_live.flags_changed = false;
            let flags = self.chat_flags_sync()?;
            if let Err(e) = self.household_send(&mut group, &leaf, &flags).await {
                self.household_live.flags_changed = true;
                result = result.and(Err(e));
            }
        }
        if self.latest_owed() {
            // The group must be saved whatever happens here.
            let sent = match self.latest_message() {
                Ok((message, extent, entries)) => self.household_send(&mut group, &leaf, &message).await.map(|()| self.latest_sent(extent, &entries)),
                Err(e) => Err(e),
            };
            result = result.and(sent);
        }
        if self.household_authority() {
            result = result.and(Box::pin(self.household_groups_step(&mut group, &leaf)).await);
        } else {
            result = result.and(Box::pin(self.group_invites_in_step()).await);
        }
        if self.state.ext.session_due.is_some() && self.household_authority() {
            result = result.and(Box::pin(self.household_session_step(&mut group, &leaf)).await);
        }
        self.save_household(&group);
        result
    }

    /// Moves this device's session clocks back by `ms`: the session and its
    /// planned rotation look that much older, as if the time had passed
    /// (tests shift the server's session rows by the same amount, so no
    /// real waiting is needed and no wall clock is faked).
    #[cfg(feature = "hostile")]
    pub fn age_session_by(&mut self, ms: u64) {
        if let Some(session) = self.state.session.as_mut() {
            session.expires_ms = session.expires_ms.saturating_sub(ms);
        }
        let at = &mut self.state.ext.session_rotate_at;
        *at = at.saturating_sub(ms);
        self.dirty = true;
    }

    /// A rotation whose reply is lost on the wire (test): the Guichet
    /// applies the request, but the answer is dropped instead of being
    /// applied to this device's state, which keeps the old session.
    #[cfg(feature = "hostile")]
    pub async fn rotate_session_dropping_reply(&mut self) -> Result<()> {
        use qxp_wire::op;
        let mut rpc = self.guichet().await?;
        let (body, _new) = self.session_rotate_request(&rpc.handshake_hash())?;
        let answer = rpc.call(op::SESSION_ROTATE, &crate::proto::encode(&body)).await;
        rpc.close().await;
        answer.map(|_| ())
    }

    /// Consecutive rotation failures, as the retry backoff counts them
    /// (test only).
    #[cfg(feature = "hostile")]
    pub fn session_rotation_failure_count(&self) -> u32 {
        self.session_rotation_failures
    }

    /// A rotation failed with this kind of error (test): schedules the
    /// retry, so a test can watch the delays grow.
    #[cfg(feature = "hostile")]
    pub fn session_rotation_failed(&mut self, transport: bool) {
        let error = if transport {
            CoreError::Network("test")
        } else {
            CoreError::Remote(qxp_wire::body::ErrorCode::Unavailable as u16)
        };
        self.session_rotation_retry(&error);
    }

    /// Sets the planned rotation, as a version before this change saved it (tests).
    #[cfg(feature = "hostile")]
    pub fn set_session_rotate_at(&mut self, at: u64) {
        self.state.ext.session_rotate_at = at;
        self.dirty = true;
    }

    /// This device rotates the session it holds: the household's
    /// authority, which then shares the new one, or a device whose
    /// session is its own (no household). An ordinary household device
    /// holds the same seed as the authority: rotating it would log the
    /// other holders out.
    fn owns_session_rotation(&self) -> bool {
        self.state.session.is_some()
            && !self.state.ext.session_not_mine
            && (self.state.ext.household_seat.is_none() || self.household_authority())
    }

    /// Plans this device's session rotation, and starts it when its time
    /// came. The next rotation is drawn inside the session's remaining
    /// lifetime; a schedule a previous version saved at or past
    /// the expiry (30 to 31 days after the login) would never run, so it
    /// is drawn again, which prolongs those sessions without a logout.
    fn session_rotation_due(&mut self) {
        if !self.owns_session_rotation() {
            return;
        }
        let now = self.now();
        let at = self.state.ext.session_rotate_at;
        let expires = self.state.session.as_ref().map_or(0, |s| s.expires_ms);
        if at == 0 || at >= expires {
            self.schedule_session_rotation();
        }
        let at = self.state.ext.session_rotate_at;
        // A session already expired rotates at once and is refused.
        if at == 0 || at > now {
            return;
        }
        if self.state.ext.household_seat.is_some() {
            self.plan_session(SessionDue::Rotate);
            self.schedule_session_rotation();
        } else {
            // The rotation itself runs in `own_session_rotation`; an
            // already planned one stands.
            self.plan_session(SessionDue::Rotate);
        }
    }

    fn schedule_session_rotation(&mut self) {
        let now = self.now();
        let at = match (self.config.household_session_rotate_ms, self.state.session.as_ref()) {
            (Some(period), _) => now.saturating_add(random_in(period)),
            (None, Some(session)) => random_in(rotation_window(now, session.expires_ms)),
            (None, None) => 0,
        };
        self.state.ext.session_rotate_at = at;
        self.dirty = true;
    }

    /// A device whose session is its own (a single-device account):
    /// rotates it at the Guichet when its time came, so using the account
    /// never ends in a forced login. A network failure is tried
    /// again shortly; only a refusal (expired, removed, or rotated away
    /// by another holder) leaves the device logged out.
    async fn own_session_rotation(&mut self) -> Result<()> {
        if self.state.ext.session_due != Some(SessionDue::Rotate) {
            return Ok(());
        }
        let unshared = self.state.ext.unshared_session;
        let attempt = {
            let mut rpc = match self.guichet().await {
                Ok(rpc) => rpc,
                Err(e) => {
                    self.session_rotation_retry(&e);
                    return Ok(());
                }
            };
            let result = self.rotate_session_on(&mut rpc).await;
            rpc.close().await;
            result
        };
        self.state.ext.session_due = None;
        match attempt {
            Ok(()) => {
                // Still this device's own session: ended if it later
                // adopts the household's, as the one it logged in with.
                if unshared.is_some() {
                    self.state.ext.unshared_session = self.state.session.as_ref().map(|s| s.id);
                }
                self.schedule_session_rotation();
                Ok(())
            }
            Err(CoreError::NotLoggedIn) => {
                self.state.ext.session_rotate_at = 0;
                self.dirty = true;
                Err(CoreError::NotLoggedIn)
            }
            Err(e) => {
                self.session_rotation_retry(&e);
                Ok(())
            }
        }
    }

    fn session_rotation_retry(&mut self, error: &CoreError) {
        // A transport failure is retried within seconds while failures
        // are few; repeated ones, and any other error from the start,
        // back off instead of hammering the Guichet. Only a
        // successful rotation resets the count.
        let transport = matches!(error, CoreError::Network(_) | CoreError::Timeout);
        let failures = self.session_rotation_failures;
        self.session_rotation_failures = failures.saturating_add(1);
        let delay = if transport && failures < SESSION_FAST_RETRIES {
            random_in(SESSION_RETRY_MS)
        } else {
            let beyond = if transport { failures.saturating_sub(SESSION_FAST_RETRIES) } else { failures };
            super::maintenance::backoff_capped(beyond, SESSION_BACKOFF_MAX_MS)
        };
        self.state.ext.session_rotate_at = self.now().saturating_add(delay);
        self.dirty = true;
        self.last_error = Some(format!("session rotation: {e}", e = error));
    }

    /// After a feed connection opens: a periodic rotation of the household
    /// session due before the end of the rotation window waits a time drawn
    /// uniformly (CSPRNG) in the window after it, as the other background
    /// requests do: the Guichet request and the household deposit
    /// never follow a new connection within a window. Never past the
    /// session's expiry though: a session with so little left that
    /// the window would outlive it rotates within what remains instead,
    /// and one already expired rotates at once.
    pub(crate) fn defer_session_rotation(&mut self) {
        let window = self.slots.rotation_window_ms();
        let at = self.state.ext.session_rotate_at;
        let now = self.now();
        let end = now.saturating_add(window);
        if window == 0 || at == 0 || at >= end {
            return;
        }
        let Some(session) = self.state.session.as_ref() else {
            return;
        };
        let mut deferred = end.saturating_add(kdf::random_below(window).unwrap_or(window / 2));
        let expires = session.expires_ms;
        if deferred >= expires {
            deferred = if expires > end { random_in((end, expires - 1)) } else { at };
        }
        self.state.ext.session_rotate_at = deferred;
        self.dirty = true;
    }

    /// Plans the household session for the other devices; a rotation
    /// planned stands.
    pub(super) fn plan_session(&mut self, step: SessionDue) {
        if self.state.ext.session_due != Some(SessionDue::Rotate) {
            self.state.ext.session_due = Some(step);
            self.dirty = true;
        }
    }

    /// Sends the household session (rotated first when due); kept for the
    /// next round when the Guichet or the Poste fails.
    async fn household_session_step(&mut self, group: &mut DeviceGroup, leaf: &DeviceLeaf) -> Result<()> {
        let message = match self.state.ext.session_due {
            Some(SessionDue::Rotate) => {
                let message = self.rotate_household_session().await?;
                // The next periodic one counts from this one.
                self.schedule_session_rotation();
                message
            }
            Some(SessionDue::Share) => self.household_session()?,
            None => return Ok(()),
        };
        // Rotated: the next try sends this session, it does not rotate again.
        self.state.ext.session_due = Some(SessionDue::Share);
        self.dirty = true;
        self.household_send(group, leaf, &message).await?;
        self.state.ext.session_due = None;
        Ok(())
    }

    /// Watches the current epoch's labels; those of epochs before the
    /// previous one are dropped (the household is this device's only
    /// user of parcel watches).
    fn household_watch(&mut self, group: &DeviceGroup) -> Result<()> {
        let watch = self.household_live.mailbox.watch(group, &self.provider)?;
        let mailbox = &self.household_live.mailbox;
        let before = self.parcel_watch.len();
        self.parcel_watch.retain(|k| mailbox.holds(k));
        if self.parcel_watch.len() != before {
            self.entry_maps.clear();
        }
        self.watch_parcels(&watch)?;
        self.household_live.watched = true;
        Ok(())
    }

    fn household_refused(&mut self, why: &dyn std::fmt::Debug) {
        self.drops.items_dropped += 1;
        self.last_error = Some(format!("household parcel refused: {why:?}"));
    }

    /// Revoked: this device is no longer in the household. The session it
    /// still holds is the household's, not its own: no rotation of it is
    /// ever planned again, which would log the devices that stay out.
    fn household_left(&mut self) {
        self.state.ext.household_seat = None;
        self.state.ext.session_rotate_at = 0;
        self.state.ext.session_due = None;
        self.state.ext.session_not_mine = true;
        self.state.ext.pending_rotation = None;
        self.state.ext.household_devices.retain(|d| d.this_device);
        self.household_live = HouseholdLive::default();
        self.dirty = true;
        self.push_event(super::ClientEvent::DevicesChanged);
    }

    /// Keeps in the device list only the devices of the group.
    fn household_reconcile(&mut self, group: &DeviceGroup) {
        let members = member_hashes(group);
        self.state.ext.household_devices.retain(|d| members.contains(&d.key_hash));
        self.dirty = true;
        self.push_event(super::ClientEvent::DevicesChanged);
    }

    /// One household application message from leaf `sender`.
    async fn household_apply(&mut self, group: &mut DeviceGroup, leaf: &DeviceLeaf, sender: u32, data: &[u8]) -> Result<()> {
        if let Ok(message) = SyncMessage::decode(data) {
            match message {
                SyncMessage::Devices(devices) => self.take_household_devices(group, leaf, devices),
                SyncMessage::ChatFlags(updates) => {
                    self.take_chat_flags(updates);
                }
                SyncMessage::Latest(extent, entries) => self.take_latest(extent, entries),
                // Only from the device of the account: chunks are read once,
                // a device must not take another's.
                SyncMessage::Transfer(_) if group.is_authority(sender) => self.take_history_message(data),
                SyncMessage::TransferTo { device, .. } if group.is_authority(sender) => {
                    let own = kdf::sha256(&[leaf.signature_public()]);
                    self.take_catch_up_message(&device, &own, data);
                }
                SyncMessage::Transfer(_) | SyncMessage::TransferTo { .. } => self.household_refused(&"transfer from an ordinary device"),
                // Only from the device of the account.
                SyncMessage::Session(_) if group.is_authority(sender) && !self.household_authority() => {
                    self.adopt_household_session(data).await?;
                }
                SyncMessage::Session(_) => self.household_refused(&"session from an ordinary device"),
                SyncMessage::GroupInvite { name, invitation } if group.is_authority(sender) && !self.household_authority() => {
                    self.take_group_invite(&name, &invitation)?;
                }
                SyncMessage::GroupInvite { .. } => {}
            }
            return Ok(());
        }
        let authority = self.household_authority();
        match Payload::decode(data)? {
            Payload::Conversations(mut entries) if !authority && self.enrollee.as_ref().is_none_or(|e| e.idle()) => {
                entries.retain(|e| {
                    !self.state.contacts.iter().any(|c| c.group_id == e.group_id.as_bytes())
                        && !self.is_group(super::groups::conversation_of_group(e.group_id.as_bytes()))
                });
                if entries.is_empty() {
                    return Ok(());
                }
                for request in self.household_enrol(&[Payload::Conversations(entries).encode()?])? {
                    self.household_send(group, leaf, &request).await?;
                }
            }
            Payload::KeyRequest(_) if authority => {
                let requester = group.signature_key_at(sender).ok_or(CoreError::NotFound)?;
                let certs = self.household_certify(&requester, data).await.map_err(|e| match e {
                    crate::household::enrol::CertifyError::Core(e) => e,
                    _ => CoreError::UntrustedKey,
                })?;
                self.household_send(group, leaf, &certs).await?;
            }
            Payload::Certificates(_) if self.enrollee.is_some() => {
                // Certificates for another device's keys do not match ours.
                let Ok(kps) = self.household_enrolled(data) else {
                    return Ok(());
                };
                for kp in kps {
                    self.household_send(group, leaf, &kp).await?;
                }
            }
            Payload::KeyPackages(entries) if authority => {
                // Each conversation at its own random time
                // (`client::household_groups`).
                let device = group.signature_key_at(sender).map(|k| kdf::sha256(&[&k]));
                self.plan_household_adds(entries, device);
            }
            Payload::Transparency(_) if self.enrollee.is_some() => self.household_live.transparency = Some(data.to_vec()),
            Payload::Welcomes(entries) if self.enrollee.is_some() => {
                let Some(kt) = self.household_live.transparency.clone() else {
                    return Ok(());
                };
                for e in entries {
                    let now = self.now();
                    let Ok(welcome) = bundle::receive(self, &e.welcome, BundleKind::Welcome, now).await else {
                        continue;
                    };
                    // A Welcome for another device opens no KeyPackage of ours.
                    let _ = self.household_join(&welcome, &kt);
                }
            }
            // For another device, or nothing this device acts on.
            _ => {}
        }
        Ok(())
    }

    /// Names the devices of the group as another device listed them.
    fn take_household_devices(&mut self, group: &DeviceGroup, leaf: &DeviceLeaf, devices: Vec<([u8; 32], String)>) {
        let members = member_hashes(group);
        let own = kdf::sha256(&[leaf.signature_public()]);
        let today = self.today();
        for (key_hash, name) in devices {
            if key_hash == own || !members.contains(&key_hash) || name.len() > super::household::MAX_DEVICE_NAME_LEN {
                continue;
            }
            let list = &mut self.state.ext.household_devices;
            match list.iter_mut().find(|d| d.key_hash == key_hash) {
                Some(d) => d.name = name,
                None => list.push(HouseholdDevice { key_hash, name, added_day: today, this_device: false }),
            }
        }
        self.household_reconcile(group);
    }
}

fn member_hashes(group: &DeviceGroup) -> Vec<[u8; 32]> {
    group.leaves().into_iter().filter_map(|l| group.signature_key_at(l)).map(|k| kdf::sha256(&[&k])).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    /// A rotation is drawn between a quarter and a half of the
    /// session's remaining lifetime, at least four weeks before its
    /// expiry while that moment is still ahead, and never at or past it.
    /// And never more than 31 days after the previous one, so a
    /// stolen seed dies as fast as it did before the session slid.
    #[test]
    fn a_rotation_is_drawn_well_before_the_session_expires() {
        let day = 86_400_000;
        let now = 1_800_000_000_000;
        // A year left: the 31-day cap binds, not the half of the year,
        // and the draw stays random inside that month.
        let (lo, hi) = super::rotation_window(now, now + 365 * day);
        assert_eq!((lo - now, hi - now), (31 * day / 2, 31 * day));
        assert!(lo < hi, "the cap must not collapse the draw onto one instant");
        // Forty days left: the four-week margin binds before the half.
        let (lo, hi) = super::rotation_window(now, now + 40 * day);
        assert_eq!((lo - now, hi - now), (10 * day, 12 * day));
        // Thirty days left (every session before this change): the margin would
        // fall below the quarter, so the fraction alone rules and the
        // draw stays random instead of collapsing onto one instant.
        let (lo, hi) = super::rotation_window(now, now + 30 * day);
        assert_eq!((lo - now, hi - now), (30 * day / 4, 15 * day));
        // Ten days left: the margin is behind us, a quarter to a half.
        let (lo, hi) = super::rotation_window(now, now + 10 * day);
        assert_eq!((lo - now, hi - now), (10 * day / 4, 5 * day));
        // Whatever remains, the drawn time is strictly before the expiry
        // and at most 31 days after the previous rotation.
        for left in [0, 1, 4, 1_000, day, 30 * day, 56 * day, 57 * day, 365 * day, 3_650 * day, 36_500 * day] {
            let (lo, hi) = super::rotation_window(now, now + left);
            assert!(lo <= hi, "left {left}");
            assert!(hi < now + left || left == 0, "left {left}: {hi} past the expiry");
            assert!(lo >= now, "left {left}: never in the past");
            assert!(hi - now <= 31 * day, "left {left}: {} days between rotations", (hi - now) / day);
        }
        // Already expired: now, and the Guichet refuses it.
        assert_eq!(super::rotation_window(now, now), (now, now));
        assert_eq!(super::rotation_window(now, now - day), (now, now));
    }
}

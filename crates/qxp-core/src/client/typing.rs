//! Typing indicator over `SIGNAL` ([`crate::signal`]), 1:1 only.
//!
//! The sender seals one signal at most every [`TYPING_INTERVAL_MS`] while
//! its user types and sends it on the Poste request connection; the first
//! signal of a connection spends a signal token, the next ones are paid by
//! it (`SIGNALS_PER_TOKEN`). A signal goes under a slot label of the
//! conversation's epoch, so the Poste relays it to the connections that
//! watch the conversation's bucket like an item; the key comes from the
//! label ([`crate::label::EpochKeys::signal_key`]). Only the conversation
//! the user has open shows them: the others' are dropped (counted).
//! Nothing here is persisted. Off in the
//! Maximum profile (a visible traffic class), when the account or the
//! conversation switch is off, and above [`TYPING_MAX_DEVICES`] leaves.

use std::collections::HashMap;

use qxp_wire::body::{ErrorCode, Signal, SignalRelay, SIGNAL_LEN, SIGNALS_PER_TOKEN, TOKEN_LEN};
use qxp_wire::op;

use super::state::{ClientEvent, ContactState};
use super::{Client, PrivacyProfile};
use crate::mls::Group;
use crate::model::ConversationId;
use crate::signal::{self, SignalKind, WINDOW_MS};
use crate::tokens::Context;
use crate::{proto, CoreError, Result};

/// At most one signal per conversation this often while typing.
pub const TYPING_INTERVAL_MS: u64 = 3_000;
/// A typing indicator is shown this long after the last signal: two
/// intervals, so one lost signal does not make it flicker.
pub const TYPING_SHOW_MS: u64 = 6_000;
/// Signals whose send time is further than this from our clock are
/// refused (stale, or a clock far off).
pub const TYPING_MAX_SKEW_MS: u64 = 60_000;
/// Typing is off in conversations with more devices than this.
pub const TYPING_MAX_DEVICES: usize = 32;

/// Signal times remembered against replays, at most.
const SEEN_SIGNALS_MAX: usize = 1_024;

/// Typing state of the client (memory only).
#[derive(Default)]
pub(crate) struct Typing {
    /// The conversation the user has open.
    open: Option<String>,
    /// Send time of the last signal taken under each label.
    seen: HashMap<[u8; 32], u32>,
    /// Peers shown typing, until when.
    until: HashMap<String, u64>,
    /// Last signal sent per conversation.
    sent: HashMap<String, u64>,
    /// Signals the current Poste request connection has paid for.
    pub(crate) prepaid: u32,
}

impl Client {
    /// Tells the core which conversation the user has open (`None`: none).
    /// Only that conversation's typing signals are shown.
    pub fn set_open_conversation(&mut self, conversation: Option<ConversationId>) {
        self.typing.open = conversation.map(|c| c.to_text());
    }

    /// Whether typing signals may be used with `contact_id`: the profile in
    /// force, the account switch and the conversation's switch allow it,
    /// and the conversation is an active one with few devices. The
    /// switches work both ways, as in other messengers: with typing off,
    /// peers' typing is not watched either.
    pub(super) fn typing_group(&self, contact_id: &str) -> Result<Option<Group>> {
        let Some(group_id) = self.typing_allowed(contact_id)? else {
            return Ok(None);
        };
        let group = Group::load(&self.provider, &group_id)?;
        if group.leaves().len() <= TYPING_MAX_DEVICES {
            return Ok(Some(group));
        }
        self.provider.keep(group);
        Ok(None)
    }

    /// The group of `contact_id` when the switches allow typing there
    /// (the device count is left to [`Self::typing_group`]).
    fn typing_allowed(&self, contact_id: &str) -> Result<Option<Vec<u8>>> {
        let Some(contact) = self.state.contacts.iter().find(|c| c.id == contact_id) else {
            return Err(CoreError::NotFound);
        };
        if self.privacy_profile() == PrivacyProfile::Maximum
            || !self.state.ext.settings.typing
            || !self.conversation_settings(Self::conversation_of(contact_id)?)?.typing
        {
            return Ok(None);
        }
        if contact.state != ContactState::Active || self.is_blocked(contact_id) {
            return Ok(None);
        }
        Ok(Some(contact.group_id.clone()))
    }

    /// The user is typing in `conversation`. Sends a signal unless one went
    /// out less than [`TYPING_INTERVAL_MS`] ago or typing is off there, on
    /// either side;
    /// returns whether one was sent.
    ///
    /// # Errors
    /// `NotFound` for an unknown conversation; network and Poste errors of
    /// the send (the indicator is best effort: nothing is queued).
    pub async fn typing(&mut self, conversation: ConversationId) -> Result<bool> {
        let contact_id = conversation.to_text();
        if self.may_write_to(&contact_id).is_err() {
            return Ok(false);
        }
        let now = self.now();
        if self.typing.sent.get(&contact_id).is_some_and(|t| now.saturating_sub(*t) < TYPING_INTERVAL_MS) {
            return Ok(false);
        }
        // Not to someone who has it off, or has said nothing yet.
        let wanted = self.others_accept(conversation, proto::ACCEPTS_TYPING);
        let Some(group) = self.typing_group(&contact_id)?.filter(|_| wanted) else {
            return Ok(false);
        };
        let group_id = group.id();
        let keys = self.current_keys(&group_id, &group)?;
        let slot = self.slot_now();
        let label = keys.make_label(slot, self.slots.tag_bits(slot, keys.class))?;
        let key = keys.signal_key(&label)?;
        let sealed = signal::seal(&key, &label, SignalKind::Typing(self.own_role(&contact_id)?), now)?;
        self.typing.sent.insert(contact_id, now);
        match self.send_signal(&label, &sealed).await {
            Ok(()) => Ok(true),
            Err(e) => {
                self.drops.signals_unsent += 1;
                Err(e)
            }
        }
    }

    /// Sends a sealed signal: on a connection that holds prepaid signals
    /// with an all-zero token, else with a fresh signal token (from the
    /// wallet only, never a refill right before an anonymous operation).
    pub(crate) async fn send_signal(&mut self, label: &[u8; 32], sealed: &[u8]) -> Result<()> {
        let prepaid = self.typing.prepaid > 0 && self.poste_reusable();
        if prepaid {
            match self.send_signal_with(&[0u8; TOKEN_LEN], label, sealed).await {
                Ok(()) => {
                    self.typing.prepaid -= 1;
                    return Ok(());
                }
                // A fresh connection after a transport failure: nothing
                // prepaid there.
                Err(CoreError::Remote(code)) if code == ErrorCode::Unauthorized as u16 => self.typing.prepaid = 0,
                Err(e) => return Err(e),
            }
        }
        let token = self.take_token(Context::Signal).await?;
        self.send_signal_with(&token, label, sealed).await?;
        self.typing.prepaid = SIGNALS_PER_TOKEN - 1;
        Ok(())
    }

    async fn send_signal_with(&mut self, token: &[u8], label: &[u8; 32], sealed: &[u8]) -> Result<()> {
        let mut body = [0u8; SIGNAL_LEN];
        Signal { token, label, sealed }.encode(&mut body)?;
        let response = self.poste_call(op::SIGNAL, &body).await?;
        if response.op != op::SIGNAL {
            return Err(CoreError::Invalid);
        }
        let relayed = SignalRelay::decode(&response.body)?;
        if relayed.label != label || relayed.sealed != sealed {
            return Err(CoreError::Invalid);
        }
        Ok(())
    }

    /// A `SIGNAL` from the feed connection.
    pub(crate) fn on_signal(&mut self, body: &[u8]) {
        if self.accept_signal(body).is_none() {
            self.drops.signals_refused += 1;
        }
    }

    fn accept_signal(&mut self, body: &[u8]) -> Option<()> {
        let relayed = SignalRelay::decode(body).ok()?;
        let label: [u8; 32] = relayed.label.try_into().ok()?;
        let now = self.now();
        let contact_id = self.typing.open.clone()?;
        let group = self.typing_group(&contact_id).ok()??;
        let keys = self
            .state
            .groups
            .iter()
            .find(|g| g.group_id == group.id())?
            .epochs
            .iter()
            .map(|r| &r.keys)
            // The epoch we are in alone: a device removed since still has
            // the keys of the ones before.
            .find(|k| k.epoch == group.epoch() && k.matches(&label))?;
        let key = keys.signal_key(&label).ok()?;
        let mut windows = vec![signal::window_of(now), signal::window_of(now.saturating_sub(TYPING_MAX_SKEW_MS))];
        windows.dedup();
        let opened = windows.into_iter().find_map(|w| signal::open(&key, &label, w, relayed.sealed).ok())?;
        let SignalKind::Typing(side) = opened.kind;
        // Another device of ours types: nothing to show, and nothing that
        // could hide the contact's own signals.
        if side == self.own_role(&contact_id).ok()? {
            return Some(());
        }
        let last = self.typing.seen.get(&label).copied();
        if last.is_some_and(|last| opened.at <= last) || opened.sent_ms().abs_diff(now) > TYPING_MAX_SKEW_MS {
            return None;
        }
        if self.typing.seen.len() >= SEEN_SIGNALS_MAX {
            self.typing.seen.clear();
        }
        self.typing.seen.insert(label, opened.at);
        // Every signal is an event: the screen hides the indicator
        // [`TYPING_SHOW_MS`] after the last one it was told of.
        self.typing.until.insert(contact_id.clone(), now + TYPING_SHOW_MS);
        self.push_event(ClientEvent::Typing { contact_id, typing: true });
        Some(())
    }

    /// The peer's message arrived: it no longer types it.
    pub(crate) fn typing_stopped(&mut self, contact_id: &str) {
        if self.typing.until.remove(contact_id).is_some_and(|u| u > self.now()) {
            self.push_event(ClientEvent::Typing {
                contact_id: contact_id.to_owned(),
                typing: false,
            });
        }
    }

    /// Ends the indicators whose time is over.
    pub(crate) fn expire_typing(&mut self) {
        let now = self.now();
        let over: Vec<String> = self.typing.until.iter().filter(|(_, u)| **u <= now).map(|(c, _)| c.clone()).collect();
        for contact_id in over {
            self.typing.until.remove(&contact_id);
            self.push_event(ClientEvent::Typing { contact_id, typing: false });
        }
    }

    /// Time until the next indicator ends, if one is shown.
    pub(crate) fn next_typing_expiry_ms(&self) -> Option<u64> {
        let now = self.now();
        self.typing.until.values().map(|u| u.saturating_sub(now)).min()
    }
}

const _: () = assert!(TYPING_SHOW_MS < WINDOW_MS && TYPING_MAX_SKEW_MS < WINDOW_MS);

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::client::bench;
    use crate::translog::KtRole;

    /// Our tablet's signal, later than the contact's under the same label,
    /// arrives first: it shows nothing and leaves no trace, so the
    /// contact's still shows, once.
    #[test]
    fn our_own_side_neither_shows_nor_hides_the_contact() {
        let mut c = bench::client().unwrap();
        let open = c.bench_conversation(1).unwrap();
        c.set_open_conversation(Some(open.conversation));
        let group = Group::load(&c.provider, &open.group_id).unwrap();
        let keys = c.current_keys(&open.group_id, &group).unwrap();
        let slot = c.slot_now();
        let label = keys.make_label(slot, c.slots.tag_bits(slot, keys.class)).unwrap();
        let key = keys.signal_key(&label).unwrap();
        let now = c.now();
        let mut take = |side: KtRole, at: u64| {
            let sealed = signal::seal(&key, &label, SignalKind::Typing(side), at).unwrap();
            c.on_signal(&[&label[..], &sealed].concat());
            (c.typing.seen.len(), c.typing.until.len(), c.drops.signals_refused)
        };
        // The conversation's own side is the inviter's.
        assert_eq!(take(KtRole::Inviter, now + 2), (0, 0, 0));
        assert_eq!(take(KtRole::Accepter, now + 1), (1, 1, 0), "the contact's earlier signal");
        assert_eq!(take(KtRole::Accepter, now + 1), (1, 1, 1), "replayed");
    }
}

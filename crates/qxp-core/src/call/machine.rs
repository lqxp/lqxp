//! The life of a one-to-one call on one device, as a function of what the
//! device sees: its user's actions, the call messages of the conversation
//! (read past a verified checkpoint, in feed order), the Studio roster and
//! the time. No I/O and no clock of its own, so each transition is a row
//! of the tests below.
//!
//! Either side may run several devices, one MLS leaf each. Every device of
//! the callee rings; the first answer in feed order wins and the others
//! stop ringing. A message counts only from the leaf that may send it at
//! that point: the inviting leaf alone cancels or hangs up for the caller,
//! the callee's devices alone answer, and the leaf whose answer won alone
//! hangs up for the callee.
//!
//! Two contacts may call each other before either reads the other's
//! invitation. Each side then holds its own unanswered call and reads the
//! other's invitation: the call with the lower id is kept on both sides
//! (both derive both ids), the other caller cancels its own and answers
//! the kept one, so they meet in one call instead of ringing each other.

use crate::model::{CallDirection, CallEnd, CallId, CallState};

/// How long an invitation rings.
pub const RING_MS: u32 = 60_000;
/// How long an answered call may wait for the other side on the Studio.
pub const CONNECT_MS: u64 = 30_000;
/// Clock difference tolerated on the sender's time of an invitation.
pub const CLOCK_SKEW_MS: u64 = 60_000;

/// Whose device sent a call message, from its MLS leaf credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Party {
    /// Another device of this account.
    Mine,
    /// A device of the contact.
    Theirs,
}

/// The sender of a call message and its position in the feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    pub party: Party,
    pub leaf: u32,
    pub seq: u64,
}

/// Call messages after the invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Accept,
    Decline,
    Cancel,
    Leave,
}

/// What the user of this device does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Accept,
    Decline,
    /// Leaves an answered call, cancels an unanswered one, declines a ring.
    HangUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    Local(Action),
    Remote(Origin, Answer),
    /// Feed position of our own answer, from the deposit acknowledgement.
    OwnAnswerAt(u64),
    /// An invitation of the contact read while our own call to them is
    /// unanswered; `ours_kept` from [`ours_kept`].
    Crossed { origin: Origin, ours_kept: bool },
    /// Another member is on the Studio.
    PeerJoined,
    Tick,
}

/// Why a call message changed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// Its sender has no say in this call at this point.
    WrongParty,
    /// Another answer came first in the feed.
    Superseded,
    /// About a call of another device of this account.
    Elsewhere,
    /// An invitation that crossed ours and lost to it.
    Crossed,
}

/// Which of two crossed calls both sides keep: the lower id. Both ids are
/// exporter outputs, so neither side picks the winner.
#[must_use]
pub fn ours_kept(ours: &CallId, theirs: &CallId) -> bool {
    ours < theirs
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Unchanged,
    /// The state changed; `send` must be deposited before it is shown.
    Moved { send: Option<Answer> },
    Dropped(Dropped),
    /// A local action the state does not allow.
    Refused,
}

/// Why an invitation does not ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteRefused {
    /// Placed by another device of this account.
    OwnDevice,
    /// Names another epoch than the one it was read in: its capability can
    /// no longer be derived here.
    StaleEpoch,
    /// Rang out before it was read.
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallMachine {
    direction: CallDirection,
    state: CallState,
    /// The caller's leaf, on the callee's devices.
    inviter: Option<u32>,
    /// The callee's leaf whose answer won, on the caller's device.
    answered_by: Option<u32>,
    ring_until_ms: u64,
    connect_until_ms: u64,
    /// Feed position of our accept, once acknowledged.
    own_answer_at: Option<u64>,
    /// A sibling's answer read while ours had no position yet.
    rival_at: Option<u64>,
    /// Our invitation was sent again in a later epoch.
    reinvited: bool,
}

impl CallMachine {
    #[must_use]
    pub fn outgoing(now_ms: u64, ring_ms: u32) -> Self {
        Self {
            direction: CallDirection::Outgoing,
            state: CallState::Calling,
            inviter: None,
            answered_by: None,
            ring_until_ms: now_ms.saturating_add(u64::from(ring_ms)),
            connect_until_ms: 0,
            own_answer_at: None,
            rival_at: None,
            reinvited: false,
        }
    }

    /// An invitation read in epoch `read_epoch`. One sent long ago rings
    /// for what is left of it, never longer than `ring_ms` from now.
    pub fn incoming(
        origin: Origin,
        invite_epoch: u64,
        read_epoch: u64,
        sent_at_ms: u64,
        ring_ms: u32,
        now_ms: u64,
    ) -> Result<Self, InviteRefused> {
        if origin.party == Party::Mine {
            return Err(InviteRefused::OwnDevice);
        }
        if invite_epoch != read_epoch {
            return Err(InviteRefused::StaleEpoch);
        }
        let ring_until = sent_at_ms.saturating_add(u64::from(ring_ms)).min(now_ms.saturating_add(u64::from(ring_ms)));
        if ring_until.saturating_add(CLOCK_SKEW_MS) < now_ms {
            return Err(InviteRefused::Expired);
        }
        Ok(Self {
            direction: CallDirection::Incoming,
            state: CallState::Ringing,
            inviter: Some(origin.leaf),
            answered_by: None,
            ring_until_ms: ring_until,
            connect_until_ms: 0,
            own_answer_at: None,
            rival_at: None,
            reinvited: false,
        })
    }

    #[must_use]
    pub fn state(&self) -> CallState {
        self.state
    }

    #[must_use]
    pub fn direction(&self) -> CallDirection {
        self.direction
    }

    #[must_use]
    pub fn inviter(&self) -> Option<u32> {
        self.inviter
    }

    #[must_use]
    pub fn answered_by(&self) -> Option<u32> {
        self.answered_by
    }

    #[must_use]
    pub fn ring_until_ms(&self) -> u64 {
        self.ring_until_ms
    }

    /// Whether our unanswered invitation may be sent again in the epoch
    /// the conversation just moved to, because the callee will read the
    /// first one in that epoch and cannot ring for it. Once per call.
    pub fn take_reinvite(&mut self) -> bool {
        let due = self.direction == CallDirection::Outgoing && self.state == CallState::Calling && !self.reinvited;
        self.reinvited |= due;
        due
    }

    fn live(&self) -> bool {
        !matches!(self.state, CallState::Ended { .. })
    }

    fn moved(&mut self, state: CallState, send: Option<Answer>) -> Step {
        self.state = state;
        Step::Moved { send }
    }

    fn end(&mut self, end: CallEnd, send: Option<Answer>) -> Step {
        self.moved(CallState::Ended { end }, send)
    }

    pub fn step(&mut self, input: Input, now_ms: u64) -> Step {
        if !self.live() {
            return match input {
                Input::Local(_) => Step::Refused,
                Input::Remote(..) => Step::Dropped(Dropped::Superseded),
                _ => Step::Unchanged,
            };
        }
        match input {
            Input::Local(action) => self.local(action, now_ms),
            Input::Remote(origin, answer) => match self.direction {
                CallDirection::Outgoing => self.remote_to_caller(origin, answer, now_ms),
                CallDirection::Incoming => self.remote_to_callee(origin, answer),
            },
            Input::OwnAnswerAt(seq) => {
                if self.direction != CallDirection::Incoming || self.own_answer_at.is_some() {
                    return Step::Unchanged;
                }
                self.own_answer_at = Some(seq);
                match self.rival_at.take() {
                    Some(rival) if rival < seq => self.end(CallEnd::AnsweredElsewhere, None),
                    Some(_) => Step::Dropped(Dropped::Superseded),
                    None => Step::Unchanged,
                }
            }
            Input::Crossed { origin, ours_kept } => {
                if self.direction != CallDirection::Outgoing || self.state != CallState::Calling {
                    return Step::Unchanged;
                }
                if origin.party == Party::Mine {
                    return Step::Dropped(Dropped::WrongParty);
                }
                if ours_kept {
                    return Step::Dropped(Dropped::Crossed);
                }
                // We answer theirs: from here on we are its callee.
                self.direction = CallDirection::Incoming;
                self.inviter = Some(origin.leaf);
                self.connect_until_ms = now_ms.saturating_add(CONNECT_MS);
                self.moved(CallState::Connecting, Some(Answer::Accept))
            }
            Input::PeerJoined => match self.state {
                // The callee can reach the Studio before its answer is read.
                CallState::Calling | CallState::Connecting => self.moved(CallState::Active, None),
                _ => Step::Unchanged,
            },
            Input::Tick => match self.state {
                CallState::Calling if now_ms >= self.ring_until_ms => self.end(CallEnd::NoAnswer, Some(Answer::Cancel)),
                CallState::Ringing if now_ms >= self.ring_until_ms => self.end(CallEnd::Missed, None),
                CallState::Connecting if now_ms >= self.connect_until_ms => {
                    self.end(CallEnd::Unreachable, Some(Answer::Leave))
                }
                _ => Step::Unchanged,
            },
        }
    }

    fn local(&mut self, action: Action, now_ms: u64) -> Step {
        match (self.direction, self.state, action) {
            (CallDirection::Incoming, CallState::Ringing, Action::Accept) => {
                self.connect_until_ms = now_ms.saturating_add(CONNECT_MS);
                self.moved(CallState::Connecting, Some(Answer::Accept))
            }
            (CallDirection::Incoming, CallState::Ringing, Action::Decline | Action::HangUp) => {
                self.end(CallEnd::Declined, Some(Answer::Decline))
            }
            (CallDirection::Outgoing, CallState::Calling, Action::HangUp) => {
                self.end(CallEnd::Cancelled, Some(Answer::Cancel))
            }
            (_, CallState::Connecting | CallState::Active, Action::HangUp) => self.end(CallEnd::HungUp, Some(Answer::Leave)),
            _ => Step::Refused,
        }
    }

    fn remote_to_caller(&mut self, origin: Origin, answer: Answer, now_ms: u64) -> Step {
        // Nobody else may answer, cancel or leave for this device.
        if origin.party == Party::Mine {
            return Step::Dropped(Dropped::WrongParty);
        }
        match (answer, self.state, self.answered_by) {
            (Answer::Accept, CallState::Calling, _) => {
                self.answered_by = Some(origin.leaf);
                self.connect_until_ms = now_ms.saturating_add(CONNECT_MS);
                self.moved(CallState::Connecting, None)
            }
            // Read after the callee reached the Studio.
            (Answer::Accept, CallState::Active, None) => {
                self.answered_by = Some(origin.leaf);
                Step::Unchanged
            }
            (Answer::Decline, CallState::Calling, _) => self.end(CallEnd::Declined, None),
            (Answer::Decline, CallState::Active, None) => self.end(CallEnd::Declined, None),
            (Answer::Accept | Answer::Decline, _, Some(_)) => Step::Dropped(Dropped::Superseded),
            (Answer::Leave, CallState::Connecting | CallState::Active, Some(leaf)) if leaf == origin.leaf => {
                self.end(CallEnd::RemoteHungUp, None)
            }
            _ => Step::Dropped(Dropped::WrongParty),
        }
    }

    fn remote_to_callee(&mut self, origin: Origin, answer: Answer) -> Step {
        match origin.party {
            Party::Theirs => {
                if Some(origin.leaf) != self.inviter {
                    return Step::Dropped(Dropped::WrongParty);
                }
                match answer {
                    Answer::Cancel => self.end(CallEnd::Cancelled, None),
                    Answer::Leave => self.end(CallEnd::RemoteHungUp, None),
                    Answer::Accept | Answer::Decline => Step::Dropped(Dropped::WrongParty),
                }
            }
            Party::Mine => match (answer, self.state) {
                (Answer::Accept | Answer::Decline, CallState::Ringing) => self.end(CallEnd::AnsweredElsewhere, None),
                // Two devices of this account answered: the first in the
                // feed wins, on both of them.
                (Answer::Accept | Answer::Decline, _) => match self.own_answer_at {
                    Some(own) if own < origin.seq => Step::Dropped(Dropped::Superseded),
                    Some(_) => self.end(CallEnd::AnsweredElsewhere, None),
                    None => {
                        self.rival_at = Some(self.rival_at.map_or(origin.seq, |r| r.min(origin.seq)));
                        Step::Unchanged
                    }
                },
                // The device that answered hangs up its own leg.
                (Answer::Leave, _) => Step::Dropped(Dropped::Elsewhere),
                (Answer::Cancel, _) => Step::Dropped(Dropped::WrongParty),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_000_000;
    const CALLER: u32 = 0;
    const CALLEE: u32 = 1;
    const CALLEE_2: u32 = 2;
    const CALLER_2: u32 = 3;
    const EPOCH: u64 = 7;

    fn theirs(leaf: u32, seq: u64) -> Origin {
        Origin { party: Party::Theirs, leaf, seq }
    }

    fn mine(leaf: u32, seq: u64) -> Origin {
        Origin { party: Party::Mine, leaf, seq }
    }

    fn ringing() -> CallMachine {
        CallMachine::incoming(theirs(CALLER, 10), EPOCH, EPOCH, T0, RING_MS, T0).unwrap()
    }

    fn calling() -> CallMachine {
        CallMachine::outgoing(T0, RING_MS)
    }

    fn after(mut m: CallMachine, inputs: &[Input]) -> CallMachine {
        for input in inputs {
            assert!(!matches!(m.step(*input, T0), Step::Refused | Step::Dropped(_)), "{input:?} in {:?}", m.state);
        }
        m
    }

    fn ended(end: CallEnd) -> CallState {
        CallState::Ended { end }
    }

    const ACCEPT: Input = Input::Local(Action::Accept);
    const DECLINE: Input = Input::Local(Action::Decline);
    const HANG_UP: Input = Input::Local(Action::HangUp);

    fn remote(origin: Origin, answer: Answer) -> Input {
        Input::Remote(origin, answer)
    }

    /// (name, machine, input, time, step, state after)
    type Row = (&'static str, CallMachine, Input, u64, Step, CallState);

    fn table() -> Vec<Row> {
        use Answer as A;
        use CallState as S;
        let moved = |send| Step::Moved { send };
        let wrong = Step::Dropped(Dropped::WrongParty);
        let superseded = Step::Dropped(Dropped::Superseded);
        let caller_connecting = || after(calling(), &[remote(theirs(CALLEE, 11), A::Accept)]);
        let caller_active = || after(caller_connecting(), &[Input::PeerJoined]);
        let callee_connecting = || after(ringing(), &[ACCEPT]);
        let callee_active = || after(callee_connecting(), &[Input::PeerJoined]);
        let ring_end = T0 + u64::from(RING_MS);
        let crossed = |origin, ours_kept| Input::Crossed { origin, ours_kept };
        let yielded = || after(calling(), &[crossed(theirs(CALLEE, 11), false)]);
        vec![
            // Caller, before an answer.
            ("caller hangs up", calling(), HANG_UP, T0, moved(Some(A::Cancel)), ended(CallEnd::Cancelled)),
            ("caller cannot accept", calling(), ACCEPT, T0, Step::Refused, S::Calling),
            ("caller cannot decline", calling(), DECLINE, T0, Step::Refused, S::Calling),
            ("callee accepts", calling(), remote(theirs(CALLEE, 11), A::Accept), T0, moved(None), S::Connecting),
            ("second callee device accepts", calling(), remote(theirs(CALLEE_2, 11), A::Accept), T0, moved(None), S::Connecting),
            ("callee declines", calling(), remote(theirs(CALLEE, 11), A::Decline), T0, moved(None), ended(CallEnd::Declined)),
            ("callee cannot cancel", calling(), remote(theirs(CALLEE, 11), A::Cancel), T0, wrong, S::Calling),
            ("callee cannot leave unanswered", calling(), remote(theirs(CALLEE, 11), A::Leave), T0, wrong, S::Calling),
            ("own device cannot accept", calling(), remote(mine(CALLER_2, 11), A::Accept), T0, wrong, S::Calling),
            ("own device cannot decline", calling(), remote(mine(CALLER_2, 11), A::Decline), T0, wrong, S::Calling),
            ("own device cannot cancel", calling(), remote(mine(CALLER_2, 11), A::Cancel), T0, wrong, S::Calling),
            ("callee on studio first", calling(), Input::PeerJoined, T0, moved(None), S::Active),
            ("still ringing", calling(), Input::Tick, ring_end - 1, Step::Unchanged, S::Calling),
            ("nobody answers", calling(), Input::Tick, ring_end, moved(Some(A::Cancel)), ended(CallEnd::NoAnswer)),
            ("caller ignores own seq", calling(), Input::OwnAnswerAt(4), T0, Step::Unchanged, S::Calling),
            // Caller, answered.
            ("second accept loses", caller_connecting(), remote(theirs(CALLEE_2, 12), A::Accept), T0, superseded, S::Connecting),
            ("late decline loses", caller_connecting(), remote(theirs(CALLEE_2, 12), A::Decline), T0, superseded, S::Connecting),
            ("answering leaf leaves", caller_connecting(), remote(theirs(CALLEE, 12), A::Leave), T0, moved(None), ended(CallEnd::RemoteHungUp)),
            ("other leaf cannot leave", caller_active(), remote(theirs(CALLEE_2, 12), A::Leave), T0, wrong, S::Active),
            ("own device cannot leave", caller_active(), remote(mine(CALLER_2, 12), A::Leave), T0, wrong, S::Active),
            ("caller leaves", caller_active(), HANG_UP, T0, moved(Some(A::Leave)), ended(CallEnd::HungUp)),
            ("callee joins", caller_connecting(), Input::PeerJoined, T0, moved(None), S::Active),
            ("callee never joins", caller_connecting(), Input::Tick, T0 + CONNECT_MS, moved(Some(A::Leave)), ended(CallEnd::Unreachable)),
            ("active has no timeout", caller_active(), Input::Tick, T0 + 10 * CONNECT_MS, Step::Unchanged, S::Active),
            ("accept read on studio", after(calling(), &[Input::PeerJoined]), remote(theirs(CALLEE, 11), A::Accept), T0, Step::Unchanged, S::Active),
            // Callee, ringing.
            ("callee accepts here", ringing(), ACCEPT, T0, moved(Some(A::Accept)), S::Connecting),
            ("callee declines here", ringing(), DECLINE, T0, moved(Some(A::Decline)), ended(CallEnd::Declined)),
            ("hang up declines", ringing(), HANG_UP, T0, moved(Some(A::Decline)), ended(CallEnd::Declined)),
            ("caller cancels", ringing(), remote(theirs(CALLER, 11), A::Cancel), T0, moved(None), ended(CallEnd::Cancelled)),
            ("caller sibling cannot cancel", ringing(), remote(theirs(CALLER_2, 11), A::Cancel), T0, wrong, S::Ringing),
            ("caller cannot accept for me", ringing(), remote(theirs(CALLER, 11), A::Accept), T0, wrong, S::Ringing),
            ("caller cannot decline for me", ringing(), remote(theirs(CALLER, 11), A::Decline), T0, wrong, S::Ringing),
            ("sibling accepts", ringing(), remote(mine(CALLEE_2, 11), A::Accept), T0, moved(None), ended(CallEnd::AnsweredElsewhere)),
            ("sibling declines", ringing(), remote(mine(CALLEE_2, 11), A::Decline), T0, moved(None), ended(CallEnd::AnsweredElsewhere)),
            ("sibling cannot cancel", ringing(), remote(mine(CALLEE_2, 11), A::Cancel), T0, wrong, S::Ringing),
            ("rings out", ringing(), Input::Tick, ring_end, moved(None), ended(CallEnd::Missed)),
            ("not on studio yet", ringing(), Input::PeerJoined, T0, Step::Unchanged, S::Ringing),
            // Callee, answered here.
            ("cannot accept twice", callee_connecting(), ACCEPT, T0, Step::Refused, S::Connecting),
            ("cannot decline after accept", callee_connecting(), DECLINE, T0, Step::Refused, S::Connecting),
            ("caller joins", callee_connecting(), Input::PeerJoined, T0, moved(None), S::Active),
            ("caller leaves the call", callee_active(), remote(theirs(CALLER, 12), A::Leave), T0, moved(None), ended(CallEnd::RemoteHungUp)),
            ("caller gave up first", callee_connecting(), remote(theirs(CALLER, 12), A::Cancel), T0, moved(None), ended(CallEnd::Cancelled)),
            ("caller never joins", callee_connecting(), Input::Tick, T0 + CONNECT_MS, moved(Some(A::Leave)), ended(CallEnd::Unreachable)),
            ("callee leaves", callee_active(), HANG_UP, T0, moved(Some(A::Leave)), ended(CallEnd::HungUp)),
            ("sibling leg ends", callee_active(), remote(mine(CALLEE_2, 12), A::Leave), T0, Step::Dropped(Dropped::Elsewhere), S::Active),
            // Both called each other.
            ("crossed, ours kept", calling(), crossed(theirs(CALLEE, 11), true), T0, Step::Dropped(Dropped::Crossed), S::Calling),
            ("crossed, theirs kept", calling(), crossed(theirs(CALLEE, 11), false), T0, moved(Some(A::Accept)), S::Connecting),
            ("crossed by own device", calling(), crossed(mine(CALLER_2, 11), false), T0, wrong, S::Calling),
            ("crossed after an answer", caller_connecting(), crossed(theirs(CALLEE, 12), false), T0, Step::Unchanged, S::Connecting),
            ("crossed while ringing", ringing(), crossed(theirs(CALLER, 11), false), T0, Step::Unchanged, S::Ringing),
            ("kept caller leaves", yielded(), remote(theirs(CALLEE, 12), A::Leave), T0, moved(None), ended(CallEnd::RemoteHungUp)),
            ("kept caller's sibling cannot leave", yielded(), remote(theirs(CALLEE_2, 12), A::Leave), T0, wrong, S::Connecting),
            ("kept caller joins", yielded(), Input::PeerJoined, T0, moved(None), S::Active),
            ("kept caller never joins", yielded(), Input::Tick, T0 + CONNECT_MS, moved(Some(A::Leave)), ended(CallEnd::Unreachable)),
            ("kept caller may still join", yielded(), Input::Tick, T0 + CONNECT_MS - 1, Step::Unchanged, S::Connecting),
        ]
    }

    #[test]
    fn transition_table() {
        for (name, mut m, input, now, step, state) in table() {
            assert_eq!(m.step(input, now), step, "{name}");
            assert_eq!(m.state(), state, "{name}");
        }
    }

    #[test]
    fn an_ended_call_takes_nothing() {
        let mut m = after(calling(), &[HANG_UP]);
        for input in [ACCEPT, DECLINE, HANG_UP] {
            assert_eq!(m.step(input, T0), Step::Refused);
        }
        assert_eq!(m.step(remote(theirs(CALLEE, 1), Answer::Accept), T0), Step::Dropped(Dropped::Superseded));
        assert_eq!(m.step(Input::Tick, u64::MAX), Step::Unchanged);
        assert_eq!(m.state(), ended(CallEnd::Cancelled));
    }

    #[test]
    fn invitations_are_checked_before_ringing() {
        assert_eq!(
            CallMachine::incoming(mine(CALLER_2, 1), EPOCH, EPOCH, T0, RING_MS, T0),
            Err(InviteRefused::OwnDevice)
        );
        for read in [EPOCH - 1, EPOCH + 1] {
            assert_eq!(
                CallMachine::incoming(theirs(CALLER, 1), EPOCH, read, T0, RING_MS, T0),
                Err(InviteRefused::StaleEpoch)
            );
        }
        let late = T0 + u64::from(RING_MS) + CLOCK_SKEW_MS + 1;
        assert_eq!(CallMachine::incoming(theirs(CALLER, 1), EPOCH, EPOCH, T0, RING_MS, late), Err(InviteRefused::Expired));
        // Within the tolerated skew it rings, already due to end.
        let m = CallMachine::incoming(theirs(CALLER, 1), EPOCH, EPOCH, T0, RING_MS, late - 1).unwrap();
        assert_eq!(m.ring_until_ms(), T0 + u64::from(RING_MS));
        // A sender clock in the future cannot stretch the ring.
        let m = CallMachine::incoming(theirs(CALLER, 1), EPOCH, EPOCH, u64::MAX, RING_MS, T0).unwrap();
        assert_eq!(m.ring_until_ms(), T0 + u64::from(RING_MS));
        assert_eq!(m.inviter(), Some(CALLER));
    }

    #[test]
    fn the_first_answer_in_the_feed_wins_on_every_device() {
        // Our accept at 20, a sibling's at 21: ours wins whatever the
        // order this device learns them in.
        let mut known_first = after(ringing(), &[ACCEPT, Input::OwnAnswerAt(20)]);
        assert_eq!(known_first.step(remote(mine(CALLEE_2, 21), Answer::Accept), T0), Step::Dropped(Dropped::Superseded));
        assert_eq!(known_first.state(), CallState::Connecting);
        let mut known_last = after(ringing(), &[ACCEPT, remote(mine(CALLEE_2, 21), Answer::Accept)]);
        assert_eq!(known_last.step(Input::OwnAnswerAt(20), T0), Step::Dropped(Dropped::Superseded));
        assert_eq!(known_last.state(), CallState::Connecting);
        // The sibling's at 19 wins, also when it was a decline.
        for answer in [Answer::Accept, Answer::Decline] {
            let mut lose_first = after(ringing(), &[ACCEPT, Input::OwnAnswerAt(20)]);
            assert_eq!(lose_first.step(remote(mine(CALLEE_2, 19), answer), T0), Step::Moved { send: None });
            assert_eq!(lose_first.state(), ended(CallEnd::AnsweredElsewhere));
            let mut lose_last = after(ringing(), &[ACCEPT, Input::PeerJoined, remote(mine(CALLEE_2, 19), answer)]);
            assert_eq!(lose_last.step(Input::OwnAnswerAt(20), T0), Step::Moved { send: None });
            assert_eq!(lose_last.state(), ended(CallEnd::AnsweredElsewhere));
        }
        // The caller keeps the first accept it reads (feed order) and
        // takes a hang-up only from that leaf.
        let mut caller = after(calling(), &[remote(theirs(CALLEE_2, 19), Answer::Accept)]);
        assert_eq!(caller.step(remote(theirs(CALLEE, 20), Answer::Accept), T0), Step::Dropped(Dropped::Superseded));
        assert_eq!(caller.answered_by(), Some(CALLEE_2));
        assert_eq!(caller.step(remote(theirs(CALLEE, 21), Answer::Leave), T0), Step::Dropped(Dropped::WrongParty));
        assert_eq!(caller.step(remote(theirs(CALLEE_2, 22), Answer::Leave), T0), Step::Moved { send: None });
        // A position learnt twice does not move the race.
        let mut m = after(ringing(), &[ACCEPT, Input::OwnAnswerAt(20)]);
        assert_eq!(m.step(Input::OwnAnswerAt(30), T0), Step::Unchanged);
        assert_eq!(m.step(remote(mine(CALLEE_2, 25), Answer::Accept), T0), Step::Dropped(Dropped::Superseded));
    }

    #[test]
    fn every_device_of_a_household_rings_and_one_answer_ends_the_others() {
        // Three callee devices read the same invitation; device 1 accepts
        // at seq 30. The other two stop ringing on reading it, the caller
        // connects to device 1 only.
        let mut devices: Vec<CallMachine> = (0..3).map(|_| ringing()).collect();
        let (first, rest) = devices.split_first_mut().unwrap();
        assert_eq!(first.step(ACCEPT, T0), Step::Moved { send: Some(Answer::Accept) });
        assert_eq!(first.step(Input::OwnAnswerAt(30), T0), Step::Unchanged);
        for other in rest {
            assert_eq!(other.step(remote(mine(CALLEE, 30), Answer::Accept), T0), Step::Moved { send: None });
            assert_eq!(other.state(), ended(CallEnd::AnsweredElsewhere));
        }
        let mut caller = calling();
        assert_eq!(caller.step(remote(theirs(CALLEE, 30), Answer::Accept), T0), Step::Moved { send: None });
        assert_eq!(caller.answered_by(), Some(CALLEE));
    }

    #[test]
    fn crossed_calls_settle_on_the_same_one_on_both_sides() {
        let (low, high) = (CallId::from_bytes([1; 32]), CallId::from_bytes([2; 32]));
        assert!(ours_kept(&low, &high) && !ours_kept(&high, &low));
        // Alice placed `low`, Bob `high`; each reads the other's invitation.
        let mut alice = calling();
        let mut bob = calling();
        let bob_kept = ours_kept(&high, &low);
        assert_eq!(bob.step(Input::Crossed { origin: theirs(CALLER, 11), ours_kept: bob_kept }, T0), Step::Moved { send: Some(Answer::Accept) });
        assert_eq!(bob.direction(), CallDirection::Incoming);
        assert_eq!(bob.inviter(), Some(CALLER));
        let alice_kept = ours_kept(&low, &high);
        assert_eq!(alice.step(Input::Crossed { origin: theirs(CALLEE, 10), ours_kept: alice_kept }, T0), Step::Dropped(Dropped::Crossed));
        // Bob's accept reaches Alice's call as any answer would.
        assert_eq!(alice.step(remote(theirs(CALLEE, 12), Answer::Accept), T0), Step::Moved { send: None });
        assert_eq!((alice.state(), bob.state()), (CallState::Connecting, CallState::Connecting));
        assert_eq!(alice.answered_by(), Some(CALLEE));
    }

    #[test]
    fn an_invitation_is_sent_again_once_and_only_while_calling() {
        let mut m = calling();
        assert!(m.take_reinvite());
        assert!(!m.take_reinvite());
        assert!(!ringing().take_reinvite());
        let mut answered = after(calling(), &[remote(theirs(CALLEE, 11), Answer::Accept)]);
        assert!(!answered.take_reinvite());
        let mut cancelled = after(calling(), &[HANG_UP]);
        assert!(!cancelled.take_reinvite());
    }
}

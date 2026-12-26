//! Polls of group conversations. The poll is a message; each vote and the
//! close are group content judged in feed order by every member:
//!
//! - a member's vote replaces its earlier one (its devices vote as one);
//! - only the author closes; votes ordered after the close never count;
//! - a poll with a close day also closes for votes proven under a
//!   checkpoint at or past the start of that day (UTC), whenever a device
//!   reads them.
//!
//! Our own votes and closes are applied only once the feed is handled up to it, as every other member
//! applies them: a peer's close ordered before our vote then wins here too.

use serde::{Deserialize, Serialize};

use super::groups::group_error;
use super::state::{ClientEvent, DepositKind, MessageStatus};
use super::Client;
use crate::model::{
    AppContent, Author, ConversationId, MemberRef, MessageId, MessageRecord, PollBallot, PollClose, PollCreate,
    PollOptionView, PollView, PollVote, SentId, Seq, StoredContent, MAX_OPTION_BYTES, MAX_POLL_OPTIONS, MAX_QUESTION_BYTES,
    MIN_POLL_OPTIONS,
};
use crate::message_id::NewMessage;
use crate::{CoreError, Result};

/// Voters kept per poll: the member cap of a group.
pub const MAX_POLL_VOTERS: usize = 1_000;
/// Ballots kept per voter. A close is ordered by the feed but can be handled
/// after a vote ordered behind it: the member's earlier vote then counts, so
/// it is not dropped when a later one comes.
// 8 votes of one member in flight around a close, more if one ever votes faster
const MAX_BALLOTS_PER_VOTER: usize = 8;
/// Own votes and closes sent and not yet reached by the feed.
pub const MAX_OWN_POLL_ACTIONS: usize = 64;
const DAY_MS: u64 = 86_400_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PollAction {
    Vote(u16),
    Close,
}

/// One of our votes or closes, read back at `seq` under a checkpoint of
/// `checkpoint_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnPollAction {
    pub conversation: ConversationId,
    pub poll: MessageId,
    pub action: PollAction,
    pub seq: u64,
    pub checkpoint_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum PollFault {
    /// Not a vote or close this poll accepts.
    Refused,
    /// A vote after the close.
    Late,
}

fn offered(poll: &PollCreate, choices: u16) -> bool {
    choices != 0 && u32::from(choices) >> poll.options.len() == 0 && (poll.multi || choices.count_ones() == 1)
}

fn closed_by_day(poll: &PollCreate, checkpoint_ms: u64) -> bool {
    poll.closes_at_day.is_some_and(|d| checkpoint_ms >= u64::from(d.0) * DAY_MS)
}

/// The ballot that counts for each member, its last in feed order, in feed
/// order. `votes` is sorted by position.
fn counted(votes: &[PollBallot]) -> Vec<PollBallot> {
    let mut seen = std::collections::HashSet::new();
    let mut last: Vec<PollBallot> = votes.iter().rev().filter(|v| seen.insert(v.member)).copied().collect();
    last.reverse();
    last
}

/// Records `ballot` unless a close is ordered before it. The member's
/// earlier ballots stay: which one counts depends on the close.
fn cast(poll: &PollCreate, votes: &mut Vec<PollBallot>, closed_at: Option<Seq>, ballot: PollBallot) -> std::result::Result<(), PollFault> {
    if !offered(poll, ballot.choices) {
        return Err(PollFault::Refused);
    }
    if closed_at.is_some_and(|c| ballot.seq > c) {
        return Err(PollFault::Late);
    }
    let kept = votes.iter().filter(|v| v.member == ballot.member).count();
    if kept == 0 && counted(votes).len() >= MAX_POLL_VOTERS {
        return Err(PollFault::Refused);
    }
    if votes.iter().any(|v| v.member == ballot.member && v.seq == ballot.seq) {
        return Ok(());
    }
    votes.push(ballot);
    // Feed order, whatever the order they were applied in (our own votes
    // are applied once covered, others' as they are read): every member
    // lists the voters alike.
    votes.sort_by_key(|v| v.seq);
    if kept >= MAX_BALLOTS_PER_VOTER {
        if let Some(oldest) = votes.iter().position(|v| v.member == ballot.member) {
            votes.remove(oldest);
        }
    }
    Ok(())
}

/// Closes at `seq` and returns how many votes were ordered after it.
fn close(votes: &mut Vec<PollBallot>, closed_at: &mut Option<Seq>, seq: Seq) -> std::result::Result<usize, PollFault> {
    if closed_at.is_some_and(|c| c <= seq) {
        return Err(PollFault::Refused);
    }
    *closed_at = Some(seq);
    let before = votes.len();
    votes.retain(|v| v.seq <= seq);
    Ok(before - votes.len())
}

fn author_member(record: &MessageRecord, own: MemberRef) -> MemberRef {
    match record.author {
        Author::Me => own,
        Author::Peer { contact_key, .. } => MemberRef(contact_key),
    }
}

impl Client {
    fn checkpoint_ms(&self) -> u64 {
        self.verifier.state().last.as_ref().map_or(0, |c| c.time_ms)
    }

    fn own_group_member(&self, conversation: ConversationId) -> Result<MemberRef> {
        self.held(conversation)?.device.own_member().map_err(group_error)
    }

    fn poll_record(&self, conversation: ConversationId, poll: MessageId) -> Result<&MessageRecord> {
        self.messages
            .conversation(conversation)
            .find(|r| r.id == poll && matches!(r.content, StoredContent::Poll { .. }))
            .ok_or(CoreError::NotFound)
    }

    /// Posts a poll in a group; returns its message id.
    pub async fn create_poll(&mut self, conversation: ConversationId, poll: PollCreate) -> Result<MessageId> {
        let options_ok = (MIN_POLL_OPTIONS..=MAX_POLL_OPTIONS).contains(&poll.options.len())
            && poll.options.iter().all(|o| !o.is_empty() && o.len() <= MAX_OPTION_BYTES);
        let open = poll.closes_at_day.is_none_or(|d| d.0 > self.today());
        if poll.question.is_empty() || poll.question.len() > MAX_QUESTION_BYTES || !options_ok || !open {
            return Err(CoreError::Invalid);
        }
        let i = self.held_index(conversation)?;
        let now = self.now();
        let expires_at_ms = self.group_expiry(i, now, now);
        let NewMessage { sent, id: msg_id } = self.new_message(conversation)?;
        let content = AppContent::PollCreate(poll.clone());
        let (seal, mls, token) = self.seal_in_group(conversation, &content, false, sent).await?;
        self.store_message(MessageRecord {
            id: msg_id,
            conversation,
            author: Author::Me,
            content: StoredContent::Poll { poll, votes: Vec::new(), closed_at: None },
            sent_at_ms: now,
            seq: None,
            status: MessageStatus::Pending,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms,
            extras: crate::model::RecordExtras::default(),
        })?;
        let kind = DepositKind::GroupMessage { msg_id: *msg_id.as_bytes() };
        self.queue_deposit(seal, mls, kind, token, now).await?;
        Ok(msg_id)
    }

    /// Votes in a poll (`choices`: bit set of option indices); replaces
    /// our earlier vote.
    pub async fn vote_poll(&mut self, conversation: ConversationId, poll: MessageId, choices: u16) -> Result<()> {
        let StoredContent::Poll { poll: draft, closed_at, .. } = &self.poll_record(conversation, poll)?.content else {
            return Err(CoreError::NotFound);
        };
        if !offered(draft, choices) {
            return Err(CoreError::Invalid);
        }
        if closed_at.is_some() || closed_by_day(draft, self.checkpoint_ms()) {
            return Err(CoreError::Conflict("poll closed"));
        }
        let content = AppContent::PollVote(PollVote { poll, choices });
        self.send_poll_action(conversation, poll, PollAction::Vote(choices), &content).await
    }

    /// Closes one of our polls.
    pub async fn close_poll(&mut self, conversation: ConversationId, poll: MessageId) -> Result<()> {
        let own = self.own_group_member(conversation)?;
        let record = self.poll_record(conversation, poll)?;
        let StoredContent::Poll { closed_at, .. } = &record.content else {
            return Err(CoreError::NotFound);
        };
        if author_member(record, own) != own {
            return Err(CoreError::Invalid);
        }
        if closed_at.is_some() {
            return Err(CoreError::Conflict("poll closed"));
        }
        let content = AppContent::PollClose(PollClose { poll });
        self.send_poll_action(conversation, poll, PollAction::Close, &content).await
    }

    async fn send_poll_action(&mut self, conversation: ConversationId, poll: MessageId, action: PollAction, content: &AppContent) -> Result<()> {
        let queued = self.state.pending.iter().filter(|p| matches!(p.kind, DepositKind::PollAction { .. })).count();
        if self.state.ext.own_poll_actions.len() + queued >= MAX_OWN_POLL_ACTIONS {
            return Err(CoreError::TooLarge);
        }
        // Queued: its feed position comes with the item read back.
        let (seal, mls, token) = self.seal_in_group(conversation, content, false, SentId::draw()?).await?;
        let now = self.now();
        self.queue_deposit(seal, mls, DepositKind::PollAction { conversation, poll, action }, token, now).await?;
        self.push_event(ClientEvent::PollUpdated { conversation: conversation.to_text(), poll: poll.to_text() });
        Ok(())
    }

    /// Our vote or close the feed put at `seq`: applied in feed order once
    /// read back ([`Self::confirm_poll_actions`]).
    pub(crate) fn own_poll_action_at(&mut self, conversation: ConversationId, poll: MessageId, action: PollAction, (seq, checkpoint_ms): (u64, u64)) {
        self.state.ext.own_poll_actions.push(OwnPollAction { conversation, poll, action, seq, checkpoint_ms });
        self.dirty = true;
    }

    /// Applies our votes and closes by the rule of our commits
    /// ([`Self::confirm_group_commits`]): read back on the feed (or a later
    /// item, `before`), every feed connection delivered past them.
    pub(crate) fn confirm_poll_actions(&mut self, before: Option<u64>) {
        if self.state.ext.own_poll_actions.is_empty() {
            return;
        }
        let covered = |a: &OwnPollAction| self.feed_delivered(a.conversation).min(before.unwrap_or(u64::MAX));
        // In a Kêr room, one the members may have refused waits for that.
        let in_flight = |seq: u64| self.state.ext.ker_in_flight.iter().any(|f| f.seq == Some(seq));
        let missing = |a: &OwnPollAction| self.is_ker_conversation(a.conversation) && a.seq >= self.feed_settled(a.conversation).unwrap_or(0);
        let (mut ready, waiting): (Vec<OwnPollAction>, Vec<OwnPollAction>) =
            self.state.ext.own_poll_actions.iter().partition(|a| a.seq < covered(a) && !in_flight(a.seq) && !missing(a) && (before.is_some() || self.verifier.was_handled(a.seq)));
        if ready.is_empty() {
            return;
        }
        self.state.ext.own_poll_actions = waiting;
        ready.sort_by_key(|a| a.seq);
        for a in ready {
            match self.own_group_member(a.conversation) {
                Ok(own) => {
                    // It counts for nobody: shown as not done.
                    if !self.apply_poll_action(a.conversation, own, a.poll, a.action, (a.seq, a.checkpoint_ms)) {
                        self.push_event(ClientEvent::GroupChangeLost { conversation: a.conversation.to_text(), message: Some(a.poll.to_text()) });
                    }
                }
                // The group is gone: nothing to apply it to.
                Err(_) => self.drops.poll_refused += 1,
            }
        }
    }

    /// A vote or close from `sender`, ordered at `seq` and proven under a
    /// checkpoint of `checkpoint_ms`. Returns whether it counts.
    // a device that catches up proves an item under the latest
    // checkpoint of its feed epoch, so a vote cast in the epoch the poll
    // closed in can still be too late for it alone (the voter is told:
    // `PollView::own_vote_uncertain`)
    pub(crate) fn apply_poll_action(&mut self, conversation: ConversationId, sender: MemberRef, poll: MessageId, action: PollAction, (seq, checkpoint_ms): (u64, u64)) -> bool {
        let own = self.own_group_member(conversation);
        let Some(record) = self.messages.get_mut(conversation, &poll) else {
            self.drops.poll_refused += 1;
            return false;
        };
        let author = own.map(|own| author_member(record, own));
        let StoredContent::Poll { poll: draft, votes, closed_at } = &mut record.content else {
            self.drops.poll_refused += 1;
            return false;
        };
        let outcome = match action {
            PollAction::Vote(_) if closed_by_day(draft, checkpoint_ms) => Err(PollFault::Late),
            PollAction::Vote(choices) => cast(draft, votes, *closed_at, PollBallot { member: sender, choices, seq: Seq(seq) }),
            PollAction::Close if author.ok() != Some(sender) => Err(PollFault::Refused),
            PollAction::Close => close(votes, closed_at, Seq(seq)).map(|late| {
                self.drops.poll_votes_after_close += late as u64;
            }),
        };
        let counts = outcome.is_ok();
        match outcome {
            Ok(()) => {
                self.dirty = true;
                self.push_event(ClientEvent::PollUpdated { conversation: conversation.to_text(), poll: poll.to_text() });
            }
            Err(PollFault::Refused) => self.drops.poll_refused += 1,
            Err(PollFault::Late) => self.drops.poll_votes_after_close += 1,
        }
        counts
    }

    /// Whether the vote at `seq` sits in the feed epoch in which `draft`
    /// closes: a member who reads it after the close proves it under a
    /// later checkpoint of that epoch, and does not count it. The Poste
    /// ends an epoch just after midnight, so the last checkpoint of the
    /// current one can be of the day after its latest.
    fn vote_uncertain(&self, draft: &PollCreate, seq: u64) -> bool {
        let Some(cp) = self.verifier.covering_checkpoint(seq) else { return false };
        let last_day = super::transport::day_of(cp.time_ms) + u32::from(cp.epoch == self.verifier.state().epoch);
        draft.closes_at_day.is_some_and(|d| d.0 <= last_day)
    }

    /// A poll of a group with its tally.
    pub fn poll_view(&self, conversation: ConversationId, poll: MessageId) -> Result<PollView> {
        let own = self.own_group_member(conversation)?;
        let record = self.poll_record(conversation, poll)?;
        let StoredContent::Poll { poll: draft, votes, closed_at } = &record.content else {
            return Err(CoreError::NotFound);
        };
        let votes = counted(votes);
        let closed = closed_at.is_some() || closed_by_day(draft, self.checkpoint_ms());
        // Ours not applied yet: ordered, then still queued.
        let ordered = self.state.ext.own_poll_actions.iter().filter(|a| a.conversation == conversation && a.poll == poll).map(|a| a.action);
        let queued = self.state.pending.iter().filter_map(|p| match p.kind {
            DepositKind::PollAction { conversation: c, poll: q, action } if c == conversation && q == poll => Some(action),
            _ => None,
        });
        let pending = ordered.chain(queued);
        let pending_vote = pending.clone().filter_map(|a| if let PollAction::Vote(c) = a { Some(c) } else { None }).next_back();
        let close_pending = pending.clone().any(|a| a == PollAction::Close);
        let options = draft
            .options
            .iter()
            .enumerate()
            .map(|(i, text)| PollOptionView {
                text: text.clone(),
                voters: votes.iter().filter(|v| v.choices & (1 << i) != 0).map(|v| v.member).collect(),
            })
            .collect();
        Ok(PollView {
            poll,
            question: draft.question.clone(),
            options,
            multi: draft.multi,
            closes_at_day: draft.closes_at_day,
            closed,
            voters: u32::try_from(votes.len()).unwrap_or(u32::MAX),
            own_vote_uncertain: votes.iter().any(|v| v.member == own && self.vote_uncertain(draft, v.seq.0)),
            own_choices: pending_vote.or_else(|| votes.iter().find(|v| v.member == own).map(|v| v.choices)).unwrap_or(0),
            can_close: !closed && !close_pending && author_member(record, own) == own,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ContactKeyId, Day};

    fn member(b: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([b; 32]))
    }

    fn ballot(m: u8, choices: u16, seq: u64) -> PollBallot {
        PollBallot { member: member(m), choices, seq: Seq(seq) }
    }

    fn poll(multi: bool) -> PollCreate {
        PollCreate { question: "When?".into(), options: vec!["mon".into(), "tue".into(), "wed".into()], multi, closes_at_day: Some(Day(20_000)) }
    }

    #[test]
    fn last_vote_in_feed_order_counts_once_per_member() {
        let p = poll(false);
        let mut votes = Vec::new();
        cast(&p, &mut votes, None, ballot(1, 0b001, 10)).unwrap();
        cast(&p, &mut votes, None, ballot(2, 0b010, 11)).unwrap();
        cast(&p, &mut votes, None, ballot(1, 0b100, 12)).unwrap();
        // An earlier vote of the same member handled late is superseded.
        cast(&p, &mut votes, None, ballot(1, 0b010, 9)).unwrap();
        assert_eq!(counted(&votes), [ballot(2, 0b010, 11), ballot(1, 0b100, 12)]);
    }

    #[test]
    fn choices_outside_the_poll_are_refused() {
        let mut votes = Vec::new();
        for (multi, choices) in [(false, 0), (false, 0b011), (false, 0b1000), (true, 0), (true, 0b1001), (true, 1 << 15)] {
            assert_eq!(cast(&poll(multi), &mut votes, None, ballot(1, choices, 5)), Err(PollFault::Refused), "{multi} {choices:#b}");
        }
        cast(&poll(true), &mut votes, None, ballot(1, 0b111, 5)).unwrap();
        assert_eq!(votes.len(), 1);
    }

    #[test]
    fn votes_ordered_after_the_close_never_count() {
        let p = poll(false);
        let (mut votes, mut closed_at) = (Vec::new(), None);
        cast(&p, &mut votes, closed_at, ballot(1, 1, 10)).unwrap();
        // Our own vote applied before a peer's earlier close was handled.
        cast(&p, &mut votes, closed_at, ballot(2, 2, 30)).unwrap();
        assert_eq!(close(&mut votes, &mut closed_at, Seq(20)), Ok(1));
        assert_eq!(cast(&p, &mut votes, closed_at, ballot(3, 1, 21)), Err(PollFault::Late));
        assert_eq!(votes, [ballot(1, 1, 10)]);
        // Closed once: a second close is refused, an earlier one moves it.
        assert_eq!(close(&mut votes, &mut closed_at, Seq(25)), Err(PollFault::Refused));
        assert_eq!(close(&mut votes, &mut closed_at, Seq(5)), Ok(1));
        assert!(votes.is_empty());
    }

    /// The close and a later vote are handled in either order (our own close
    /// waits for its coverage while others' votes are read): the vote before
    /// the close counts on every member.
    #[test]
    fn a_vote_after_the_close_never_takes_back_the_one_before_it() {
        let p = poll(false);
        let (mut votes, mut closed_at) = (Vec::new(), None);
        cast(&p, &mut votes, closed_at, ballot(1, 0b001, 10)).unwrap();
        cast(&p, &mut votes, closed_at, ballot(1, 0b010, 30)).unwrap();
        assert_eq!(close(&mut votes, &mut closed_at, Seq(20)), Ok(1));
        assert_eq!(counted(&votes), [ballot(1, 0b001, 10)]);
    }

    #[test]
    fn ballots_kept_per_voter_are_bounded() {
        let p = poll(false);
        let mut votes = Vec::new();
        for seq in 1..100 {
            cast(&p, &mut votes, None, ballot(1, 1, seq)).unwrap();
        }
        assert_eq!(votes.len(), MAX_BALLOTS_PER_VOTER);
        assert_eq!(counted(&votes), [ballot(1, 1, 99)]);
    }

    #[test]
    fn votes_are_listed_in_feed_order_whatever_order_they_came_in() {
        let p = poll(false);
        let mut votes = Vec::new();
        cast(&p, &mut votes, None, ballot(2, 1, 30)).unwrap();
        cast(&p, &mut votes, None, ballot(1, 1, 10)).unwrap();
        cast(&p, &mut votes, None, ballot(3, 2, 20)).unwrap();
        assert_eq!(votes, [ballot(1, 1, 10), ballot(3, 2, 20), ballot(2, 1, 30)]);
    }

    #[test]
    fn voters_are_bounded() {
        let p = poll(false);
        let mut votes: Vec<PollBallot> =
            (0..MAX_POLL_VOTERS).map(|i| PollBallot { member: MemberRef(ContactKeyId::from_bytes(crate::kdf::sha256(&[&i.to_be_bytes()]))), choices: 1, seq: Seq(1) }).collect();
        assert_eq!(cast(&p, &mut votes, None, ballot(1, 1, 2)), Err(PollFault::Refused));
        let first = votes[0].member;
        cast(&p, &mut votes, None, PollBallot { member: first, choices: 2, seq: Seq(3) }).unwrap();
    }

    #[test]
    fn a_close_day_closes_from_its_first_millisecond() {
        let p = poll(false);
        assert!(!closed_by_day(&p, 20_000 * DAY_MS - 1));
        assert!(closed_by_day(&p, 20_000 * DAY_MS));
        assert!(!closed_by_day(&PollCreate { closes_at_day: None, ..p }, u64::MAX));
    }
}

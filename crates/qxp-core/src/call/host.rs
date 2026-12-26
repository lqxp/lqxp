//! Host controls of a group call: the waiting room, mute-all and removal.
//!
//! They travel as call messages of the group conversation (MLS, read in
//! feed order), so every member sees the same sequence and judges it under
//! the same group policy, as for the other moderation rules. A host is a
//! member whose role holds the mute right. An honest client applies a
//! control only from a host and counts the others as refused; a modified
//! client can still send whatever it likes, but no honest member lets a
//! member it did not see admitted, or saw removed, into its call.
//!
//! Mute-all is a request: each client turns its own microphone off once,
//! and its user may turn it on again. Nobody can keep someone else's
//! microphone off, since every client encrypts its own media.

use std::collections::BTreeSet;

use crate::group::policy::{Policy, MAX_MEMBER_CAP};
use crate::model::{MemberRef, Permissions};

/// Most members waiting at once: the largest group.
pub const MAX_WAITING: usize = MAX_MEMBER_CAP as usize;

/// A control message of a group call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostControl {
    /// The sender asks to join a call that has a waiting room.
    JoinRequest,
    Admit(MemberRef),
    Deny(MemberRef),
    /// Asks every other member to turn its microphone off.
    MuteAll,
    /// Takes a member out of the call; admitting it again lets it back.
    Remove(MemberRef),
}

/// What an accepted control changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterChange {
    Waiting(MemberRef),
    Admitted(MemberRef),
    Denied(MemberRef),
    MutedAll { by: MemberRef },
    Removed(MemberRef),
}

/// Why a control changed nothing. Static, no peer data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlRefusal {
    /// A host control from a member without the mute right.
    NotHost,
    /// A join request in a call without a waiting room.
    NoWaitingRoom,
    /// A join request from a member already in, or already waiting.
    AlreadyIn,
    /// Admit or deny of a member that is not waiting (or removed, for
    /// admit).
    NotWaiting,
    /// Removal of a host, the sender included: hosts settle that through
    /// group roles.
    HostTarget,
    /// [`MAX_WAITING`] members already wait.
    Full,
}

/// Who may take part in one group call, as this device saw its controls.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallRoster {
    waiting_room: bool,
    /// In the order of their requests.
    waiting: Vec<MemberRef>,
    admitted: BTreeSet<MemberRef>,
    removed: BTreeSet<MemberRef>,
}

#[must_use]
pub fn is_host(policy: &Policy, member: MemberRef) -> bool {
    policy.permissions_of(member).contains(Permissions::MUTE)
}

impl CallRoster {
    /// A call as its invitation set it: with or without a waiting room.
    #[must_use]
    pub fn new(waiting_room: bool) -> Self {
        Self { waiting_room, ..Self::default() }
    }

    #[must_use]
    pub fn waiting_room(&self) -> bool {
        self.waiting_room
    }

    /// Members waiting, oldest request first.
    #[must_use]
    pub fn waiting(&self) -> &[MemberRef] {
        &self.waiting
    }

    /// Members a host removed and nobody admitted again.
    pub fn removed(&self) -> impl Iterator<Item = MemberRef> + '_ {
        self.removed.iter().copied()
    }

    /// Whether `member`'s media and announcements belong in the call:
    /// never once removed (until admitted again); behind a waiting room,
    /// only hosts and admitted members.
    #[must_use]
    pub fn may_take_part(&self, policy: &Policy, member: MemberRef) -> bool {
        if self.removed.contains(&member) {
            return false;
        }
        !self.waiting_room || is_host(policy, member) || self.admitted.contains(&member)
    }

    /// Applies one control from `sender`, under the group policy in force
    /// at its feed position.
    ///
    /// # Errors
    /// The [`ControlRefusal`] that left the roster unchanged.
    pub fn apply(&mut self, policy: &Policy, sender: MemberRef, control: HostControl) -> Result<RosterChange, ControlRefusal> {
        if control == HostControl::JoinRequest {
            if !self.waiting_room {
                return Err(ControlRefusal::NoWaitingRoom);
            }
            if self.waiting.contains(&sender) || self.may_take_part(policy, sender) {
                return Err(ControlRefusal::AlreadyIn);
            }
            if self.waiting.len() >= MAX_WAITING {
                return Err(ControlRefusal::Full);
            }
            self.waiting.push(sender);
            return Ok(RosterChange::Waiting(sender));
        }
        if !is_host(policy, sender) {
            return Err(ControlRefusal::NotHost);
        }
        match control {
            HostControl::JoinRequest => Err(ControlRefusal::NoWaitingRoom),
            HostControl::Admit(member) => {
                let waited = self.waiting.contains(&member);
                if !waited && !self.removed.contains(&member) {
                    return Err(ControlRefusal::NotWaiting);
                }
                self.waiting.retain(|m| *m != member);
                self.removed.remove(&member);
                self.admitted.insert(member);
                Ok(RosterChange::Admitted(member))
            }
            HostControl::Deny(member) => {
                if !self.waiting.contains(&member) {
                    return Err(ControlRefusal::NotWaiting);
                }
                self.waiting.retain(|m| *m != member);
                Ok(RosterChange::Denied(member))
            }
            HostControl::MuteAll => Ok(RosterChange::MutedAll { by: sender }),
            HostControl::Remove(member) => {
                if is_host(policy, member) {
                    return Err(ControlRefusal::HostTarget);
                }
                self.waiting.retain(|m| *m != member);
                self.admitted.remove(&member);
                self.removed.insert(member);
                Ok(RosterChange::Removed(member))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::model::{ContactKeyId, GroupKind, GroupRole};

    fn member(n: u8) -> MemberRef {
        MemberRef(ContactKeyId::from_bytes([n; 32]))
    }

    /// Owner 1, moderator 2, plain members 3 to 5.
    fn policy() -> Policy {
        Policy::new(GroupKind::Community, member(1)).with_role(member(2), Some(GroupRole::Moderator)).unwrap()
    }

    #[test]
    fn waiting_room_admits_only_through_a_host() {
        let p = policy();
        let mut roster = CallRoster::new(true);
        assert!(roster.may_take_part(&p, member(1)) && roster.may_take_part(&p, member(2)));
        assert!(!roster.may_take_part(&p, member(3)));
        assert_eq!(roster.apply(&p, member(3), HostControl::JoinRequest), Ok(RosterChange::Waiting(member(3))));
        assert_eq!(roster.apply(&p, member(4), HostControl::JoinRequest), Ok(RosterChange::Waiting(member(4))));
        assert_eq!(roster.apply(&p, member(3), HostControl::JoinRequest), Err(ControlRefusal::AlreadyIn));
        assert_eq!(roster.apply(&p, member(1), HostControl::JoinRequest), Err(ControlRefusal::AlreadyIn));
        assert_eq!(roster.waiting(), [member(3), member(4)]);
        assert_eq!(roster.apply(&p, member(2), HostControl::Admit(member(3))), Ok(RosterChange::Admitted(member(3))));
        assert!(roster.may_take_part(&p, member(3)));
        assert_eq!(roster.apply(&p, member(1), HostControl::Deny(member(4))), Ok(RosterChange::Denied(member(4))));
        assert!(!roster.may_take_part(&p, member(4)));
        assert_eq!(roster.apply(&p, member(1), HostControl::Deny(member(4))), Err(ControlRefusal::NotWaiting));
        assert_eq!(roster.apply(&p, member(1), HostControl::Admit(member(5))), Err(ControlRefusal::NotWaiting));
        assert!(roster.waiting().is_empty());
    }

    /// A modified client sends host controls without the right: every
    /// honest member refuses each of them and its roster stays as it was.
    #[test]
    fn controls_from_a_non_host_change_nothing() {
        let p = policy();
        let mut honest = CallRoster::new(true);
        honest.apply(&p, member(4), HostControl::JoinRequest).unwrap();
        honest.apply(&p, member(5), HostControl::JoinRequest).unwrap();
        let before = honest.clone();
        let forged = [
            HostControl::Admit(member(4)),
            HostControl::Admit(member(3)),
            HostControl::Deny(member(5)),
            HostControl::MuteAll,
            HostControl::Remove(member(1)),
            HostControl::Remove(member(5)),
        ];
        for control in forged {
            assert_eq!(honest.apply(&p, member(3), control), Err(ControlRefusal::NotHost), "{control:?}");
            // A waiting member asking for itself is no host either.
            assert_eq!(honest.apply(&p, member(4), control), Err(ControlRefusal::NotHost), "{control:?}");
        }
        assert_eq!(honest, before);
        assert!(!honest.may_take_part(&p, member(3)) && !honest.may_take_part(&p, member(4)));
        // Once its role is taken away, a former moderator is refused too.
        let demoted = p.with_role(member(2), None).unwrap();
        assert_eq!(honest.apply(&demoted, member(2), HostControl::Admit(member(4))), Err(ControlRefusal::NotHost));
    }

    #[test]
    fn removal_holds_until_admitted_again_and_spares_hosts() {
        let p = policy();
        let mut roster = CallRoster::new(false);
        assert!(roster.may_take_part(&p, member(3)));
        assert_eq!(roster.apply(&p, member(3), HostControl::JoinRequest), Err(ControlRefusal::NoWaitingRoom));
        assert_eq!(roster.apply(&p, member(2), HostControl::Remove(member(3))), Ok(RosterChange::Removed(member(3))));
        assert!(!roster.may_take_part(&p, member(3)));
        assert_eq!(roster.apply(&p, member(2), HostControl::Remove(member(1))), Err(ControlRefusal::HostTarget));
        assert_eq!(roster.apply(&p, member(1), HostControl::Remove(member(2))), Err(ControlRefusal::HostTarget));
        assert_eq!(roster.apply(&p, member(1), HostControl::Remove(member(1))), Err(ControlRefusal::HostTarget));
        assert_eq!(roster.apply(&p, member(1), HostControl::Admit(member(3))), Ok(RosterChange::Admitted(member(3))));
        assert!(roster.may_take_part(&p, member(3)));
        assert_eq!(roster.apply(&p, member(2), HostControl::MuteAll), Ok(RosterChange::MutedAll { by: member(2) }));
    }

    #[test]
    fn the_waiting_list_is_bounded() {
        let p = policy();
        let mut roster = CallRoster::new(true);
        for i in 0..MAX_WAITING {
            let mut key = [0xa0; 32];
            key[..8].copy_from_slice(&(i as u64).to_be_bytes());
            roster.apply(&p, MemberRef(ContactKeyId::from_bytes(key)), HostControl::JoinRequest).unwrap();
        }
        assert_eq!(roster.apply(&p, member(3), HostControl::JoinRequest), Err(ControlRefusal::Full));
        assert_eq!(roster.waiting().len(), MAX_WAITING);
    }
}

//! One membership in a call on the Studio (`/v2/studio`): Noise hybridNK
//! against the Poste's pinned key, `CALL_JOIN` paid with a call token,
//! then sealed signals and media states relayed between members. The link
//! knows the call capability and its own peer number; which conversation
//! the call belongs to is the caller's business ([`super::calls`]).

use qxp_wire::body::{
    CallJoin, CallJoined, CallLeave, CallRefused, CallRole, CallRoster, CallSignal, ErrorBody, MediaState, RelayBox, RelayKind,
    RosterChange, CALL_JOIN_LEN, CALL_SIGNAL_LEN, MEDIA_STATE_LEN, RELAY_PEER, SIGNAL_BOX_LEN,
};
use qxp_wire::{decode_message, op, Direction, Plane};

use super::rpc::Rpc;
use super::transport::Platform;
use crate::call::{CallCap, CallError, Signal, SignalKind, SignalReceiver, SignalSender};
use crate::model::CallCounts;
use crate::noise::StaticPublic;
use crate::{CoreError, Result};

/// A keep-alive `PING` goes out after this much silence from us; the
/// Studio drops a member silent for twice as long.
pub const STUDIO_PING_MS: u64 = 30_000;
/// The renewal token is sent this long before the Studio's deadline (a
/// quarter of the period when that is shorter).
pub const RENEW_MARGIN_MS: u64 = 30_000;

fn renew_delay(period_ms: u32) -> u64 {
    let period = u64::from(period_ms);
    period - RENEW_MARGIN_MS.min(period / 4)
}

/// URL of the Studio, next to the Poste's request plane.
pub fn studio_url(poste_rpc_url: &str) -> Result<String> {
    poste_rpc_url
        .strip_suffix("/v2/poste/rpc")
        .map(|base| format!("{base}/v2/studio"))
        .ok_or(CoreError::Invalid)
}

/// What the Studio sent, opened and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StudioEvent {
    Signal { from: u32, signal: Signal },
    /// A message of the media relay (TURN credentials, SDP answer, stream
    /// changes); read in clear inside the Noise channel.
    Relay { kind: RelayKind, content: Vec<u8> },
    MediaState { from: u32, flags: u8, reaction: u8 },
    Joined(u32),
    Left(u32),
    /// The Studio ended our membership.
    Refused(qxp_wire::body::RefusalReason),
    /// The Studio closed the connection or said `GOAWAY`.
    Closed,
}

/// A joined membership.
pub struct StudioLink {
    rpc: Rpc,
    joined: CallJoined,
    sender: SignalSender,
    receiver: SignalReceiver,
    /// When the next renewal token is due (ms since the epoch).
    renew_at: u64,
    /// Last time we sent anything.
    sent_at: u64,
    /// Records the Studio sent that were not expected (`ERROR` included).
    unexpected: u64,
}

impl StudioLink {
    /// Connects and joins the call of `cap`. A refusal of the Studio is
    /// [`CoreError::CallRefused`].
    pub async fn join(
        platform: &dyn Platform,
        url: &str,
        server: &StaticPublic,
        cap: &CallCap,
        token: &[u8],
        role: CallRole,
        media: u8,
    ) -> Result<Self> {
        let mut rpc = Rpc::open(platform, url, Plane::Studio, server).await?;
        let mut body = [0u8; CALL_JOIN_LEN];
        CallJoin { call_ref: cap.call_ref().0, token, role, media }.encode(&mut body)?;
        let answer = rpc.call(op::CALL_JOIN, &body).await;
        let answer = match answer {
            Ok(a) => a,
            Err(e) => {
                rpc.close().await;
                return Err(e);
            }
        };
        let joined = match answer.op {
            op::CALL_JOINED => CallJoined::decode(&answer.body)?,
            op::CALL_REFUSED => {
                rpc.close().await;
                return Err(CoreError::CallRefused(CallRefused::decode(&answer.body)?.reason));
            }
            _ => {
                rpc.close().await;
                return Err(CoreError::Invalid);
            }
        };
        let now = platform.now_ms();
        Ok(Self {
            rpc,
            sender: SignalSender::new(cap, joined.peer)?,
            receiver: SignalReceiver::new(cap, joined.peer)?,
            renew_at: now + renew_delay(joined.token_renew_ms),
            sent_at: now,
            joined,
            unexpected: 0,
        })
    }

    /// Our number in the call.
    #[must_use]
    pub fn peer(&self) -> u32 {
        self.joined.peer
    }

    /// Most members the Studio lets into one call.
    #[must_use]
    pub fn max_peers(&self) -> u16 {
        self.joined.max_peers
    }

    /// Refusals of incoming boxes so far, and unexpected Studio records.
    #[must_use]
    pub fn counts(&self) -> CallCounts {
        CallCounts { studio_errors: self.unexpected, ..self.receiver.counts() }
    }

    pub(crate) fn announcement_refused(&mut self) {
        self.receiver.announcement_refused();
    }

    /// Whether a renewal token is due at `now`.
    #[must_use]
    pub fn renewal_due(&self, now: u64) -> bool {
        now >= self.renew_at
    }

    /// When something must be sent (renewal or keep-alive).
    #[must_use]
    pub fn next_due(&self) -> u64 {
        self.renew_at.min(self.sent_at + STUDIO_PING_MS)
    }

    async fn send_record(&mut self, code: u8, body: &[u8], now: u64) -> Result<()> {
        self.rpc.push(code, body).await?;
        self.sent_at = now;
        Ok(())
    }

    /// Sends a signal to `to` (0: every other member).
    pub async fn signal(&mut self, to: u32, kind: SignalKind, payload: &[u8], now: u64) -> Result<()> {
        let sealed = self.sender.seal_signal(to, kind, payload)?;
        let mut body = vec![0u8; CALL_SIGNAL_LEN];
        CallSignal { peer: to, sealed: &sealed }.encode(&mut body)?;
        self.send_record(op::CALL_SIGNAL, &body, now).await
    }

    /// Asks the relay for one layer of each stream (`LAYER_OFF`: none).
    pub async fn select_layers(&mut self, choices: &[qxp_wire::body::LayerChoice], now: u64) -> Result<()> {
        let body = qxp_wire::body::LayerSelect::new(choices).map_err(|_| CoreError::Invalid)?.encode();
        self.send_record(op::LAYER_SELECT, &body, now).await
    }

    /// Sends a request to the media relay (open the session, our offer).
    pub async fn relay(&mut self, kind: RelayKind, content: &[u8], now: u64) -> Result<()> {
        if !kind.from_client() {
            return Err(CoreError::Invalid);
        }
        let mut sealed = vec![0u8; SIGNAL_BOX_LEN];
        RelayBox { kind, content }.encode(&mut sealed)?;
        let mut body = vec![0u8; CALL_SIGNAL_LEN];
        CallSignal { peer: RELAY_PEER, sealed: &sealed }.encode(&mut body)?;
        self.send_record(op::CALL_SIGNAL, &body, now).await
    }

    /// Sends our media flags, and a reaction (0: none), to every other
    /// member.
    pub async fn media_state(&mut self, flags: u8, reaction: u8, now: u64) -> Result<()> {
        let sealed = self.sender.seal_state(flags, reaction)?;
        let mut body = [0u8; MEDIA_STATE_LEN];
        MediaState { peer: 0, sealed: &sealed }.encode(&mut body)?;
        self.send_record(op::MEDIA_STATE, &body, now).await
    }

    /// Pays the next period of the membership.
    pub async fn renew(&mut self, token: &[u8], now: u64) -> Result<()> {
        self.send_record(op::CALL_TOKEN, token, now).await?;
        self.renew_at = now + renew_delay(self.joined.token_renew_ms);
        Ok(())
    }

    /// Keep-alive.
    pub async fn ping(&mut self, now: u64) -> Result<()> {
        self.send_record(op::PING, &now.to_be_bytes(), now).await
    }

    /// Waits up to `timeout_ms` for the next message of the Studio.
    /// `Err(Timeout)` when nothing came.
    pub async fn next(&mut self, timeout_ms: u64) -> Result<Vec<StudioEvent>> {
        let Some(plain) = self.rpc.receive(timeout_ms).await? else {
            return Ok(vec![StudioEvent::Closed]);
        };
        let parsed = decode_message(&plain, Direction::ServerToClient)?;
        let mut events = Vec::new();
        for record in parsed.records() {
            match record.op {
                op::CALL_SIGNAL => {
                    let s = CallSignal::decode(record.body)?;
                    if s.peer == RELAY_PEER {
                        match RelayBox::decode(s.sealed) {
                            Ok(b) if !b.kind.from_client() => {
                                events.push(StudioEvent::Relay { kind: b.kind, content: b.content.to_vec() });
                            }
                            _ => self.unexpected += 1,
                        }
                        continue;
                    }
                    match self.receiver.open_signal(s.peer, s.sealed) {
                        Ok(signal) => events.push(StudioEvent::Signal { from: s.peer, signal }),
                        // Counted by the receiver.
                        Err(_) => continue,
                    }
                }
                op::MEDIA_STATE => {
                    let s = MediaState::decode(record.body)?;
                    match self.receiver.open_state(s.peer, s.sealed) {
                        Ok((flags, reaction)) => events.push(StudioEvent::MediaState { from: s.peer, flags, reaction }),
                        Err(_) => continue,
                    }
                }
                op::CALL_ROSTER => {
                    for entry in CallRoster::decode(record.body)?.iter() {
                        if entry.peer == self.joined.peer {
                            continue;
                        }
                        events.push(match entry.change {
                            RosterChange::Joined => StudioEvent::Joined(entry.peer),
                            RosterChange::Left => {
                                self.receiver.peer_left(entry.peer);
                                StudioEvent::Left(entry.peer)
                            }
                        });
                    }
                }
                op::CALL_REFUSED => events.push(StudioEvent::Refused(CallRefused::decode(record.body)?.reason)),
                op::GOAWAY => events.push(StudioEvent::Closed),
                // Answers to renewals and keep-alives.
                op::CALL_JOINED | op::PONG => {}
                op::ERROR => {
                    ErrorBody::decode(record.body)?;
                    self.unexpected += 1;
                }
                _ => self.unexpected += 1,
            }
        }
        Ok(events)
    }

    /// Drops every member of the call reference, this one included
    /// (`CALL_CLOSE`); the Studio then closes the connection.
    pub async fn close(&mut self, now: u64) -> Result<()> {
        let body = CallLeave { session: self.joined.session }.encode();
        self.send_record(op::CALL_CLOSE, &body, now).await
    }

    /// Leaves the call and closes the connection.
    pub async fn leave(mut self, now: u64) {
        let body = CallLeave { session: self.joined.session }.encode();
        // Best effort: the Studio also drops the member when the socket closes.
        self.send_record(op::CALL_LEAVE, &body, now).await.ok();
        self.rpc.close().await;
    }
}

impl From<CallError> for CoreError {
    fn from(e: CallError) -> Self {
        match e {
            CallError::AuthFailed | CallError::BadSignature => Self::AuthFailed,
            CallError::Full => Self::TooLarge,
            _ => Self::Invalid,
        }
    }
}

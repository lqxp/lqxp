//! Public channels on the reader side: the default channel every account
//! reads, and the user-created channels this account follows
//! (`followed`), each read the same way on a connection of its own.
//! For the default channel: every account reads it;
//! nothing about the reader reaches the server: a reader connection is a
//! feed connection of its own, opened only while the channel is on screen,
//! paid with one unlinkable subscription token, with no resume token and
//! no label of ours. It asks for the log from the first leaf this client
//! lacks, so opening the channel catches up and keeping it open receives
//! new posts live.
//!
//! Leaves wait in the connection until a head covers them; the head must
//! verify with the pinned Poste key, carry enough witness cosignatures
//! (fetched over HTTP) and extend the verified log, or nothing of it is
//! shown. A head whose cosignatures cannot be had is kept and asked again
//! with a doubling delay; after `WITNESS_GIVE_UP_MS` the reader stops
//! asking and raises `channel-not-witnessed` until a later head verifies.
//! Missing leaves are fetched again on a new connection once; a
//! second miss raises `channel-withheld`. A head that forks or goes back
//! raises `channel-split-view` and stops the channel until the user
//! acknowledges it. Every connection costs a token, so connections that
//! end within `SHORT_CONNECTION_MS` are limited: after
//! `MAX_SHORT_CONNECTIONS` of them in `SHORT_CONNECTION_WINDOW_MS`, opening
//! is refused until the oldest leaves the window.
//!
//! acknowledges it. A head cosigned more than [`CHANNEL_FRESH_MS`] ago is
//! refused, and the channel shows as stale once the last head is that old:
//! a server that stops the log before a revocation cannot keep showing
//! the revoked moderator's posts as current.
//!
//! The channel owner's own client also checks that a revocation it handed
//! to the Poste shows up in the log, and raises
//! `channel-revocation-withheld` when it has not after
//! [`CHANNEL_FRESH_MS`].

use std::collections::{BTreeMap, VecDeque};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine as _;
use qxp_wire::body::{ErrorBody, Item, LogSubscribe, Subscribe, Subscribed, LOG_SUBSCRIBE_LEN, SUBSCRIBE_CHANNEL, SUBSCRIBE_LEN};
use qxp_wire::{decode_message, op, Direction, Flags, MessageBuilder, Plane};
use serde::{Deserialize, Serialize};

use super::feedconn::FeedStatus;
use super::rpc::{hello_message, parse_welcome, HANDSHAKE_TIMEOUT_MS};
use super::transport::Socket;
use super::{ChannelConfig, Client, ClientEvent};
use crate::channel::{
    leaf_of_envelope, ChannelCheckpoint, ChannelEvent, ChannelFault, ChannelId, ChannelTrust, ChannelUpdate, ChannelVerifier,
    ModeratorId, CHANNEL_FRESH_MS, LEAF_MAX_LEN, MAX_MODERATORS, MAX_UPDATE_LEAVES,
};
use crate::model::{
    Alarm, ChannelCounts, ChannelHealth, ChannelPage, ChannelPostView, ChannelRemoval, ChannelStatusView, Day,
};
use crate::tokens::Context;
use crate::{CoreError, Result};

/// Posts kept locally; older ones are dropped (counted).
pub const MAX_CHANNEL_POSTS: usize = 2_000;
/// Most posts in one page.
pub const MAX_CHANNEL_PAGE: u32 = 200;
/// Cosignatures read for one head (witnesses are at most 32).
const MAX_COSIGNATURES: usize = 64;
/// First wait before the cosignatures of a kept head are asked again; it
/// doubles up to `WITNESS_RETRY_MAX_MS`. Until the reader gives up that is
/// 8 requests of about 4.5 KB, once per outage and only while the channel
/// is open.
pub const WITNESS_RETRY_MS: u64 = 1_000;
pub const WITNESS_RETRY_MAX_MS: u64 = 30_000;
pub const WITNESS_GIVE_UP_MS: u64 = 120_000;
/// A connection that asks to reconnect sooner than this after it opened
/// counts against the limit below: a Poste that breaks every connection
/// would otherwise spend one subscription token per reconnect.
pub const SHORT_CONNECTION_MS: u64 = 30_000;
pub const SHORT_CONNECTION_WINDOW_MS: u64 = 600_000;
pub const MAX_SHORT_CONNECTIONS: usize = 4;

/// One verified post, as kept in the client state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPostRecord {
    pub index: u64,
    pub moderator: [u8; 32],
    pub author: String,
    pub day: u32,
    pub reply_to: Option<u64>,
    pub text: String,
    pub removed: Option<ChannelRemoval>,
}

/// What is persisted of the channel (inside the encrypted state).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChannelRecord {
    /// Base64 of [`ChannelVerifier::snapshot`].
    pub verifier: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub posts: Vec<ChannelPostRecord>,
    /// A split view was seen and not yet acknowledged.
    pub split_view: bool,
    /// Witness time of the verified head (0: none yet).
    pub witnessed_ms: u64,
    /// Revocations the channel owner handed to the Poste and has not yet
    /// seen in the log.
    pub expected_revocations: Vec<ExpectedRevocation>,
}

/// A revocation the owner waits to see in the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedRevocation {
    pub moderator: [u8; 32],
    pub issued_ms: u64,
    /// The alarm was raised (once).
    pub alarmed: bool,
}

/// A signed head kept until enough witnesses cosign it.
struct WaitingHead {
    body: Vec<u8>,
    tree_size: u64,
    since_ms: u64,
    retry_at_ms: u64,
    delay_ms: u64,
}

pub(crate) struct ChannelReader {
    feed_id: u32,
    /// `None`: the default channel (`SUBSCRIBE`); a followed log otherwise
    /// (`LOG_SUBSCRIBE`, `channel=` on its HTTP requests).
    pub(crate) log: Option<ChannelId>,
    cosignatures_url: String,
    /// Posts kept locally.
    max_posts: usize,
    verifier: ChannelVerifier,
    record: ChannelRecord,
    open: bool,
    /// Leaves under a head were missing on the last connection: the next
    /// one fetches them, and a second miss raises the alarm.
    refetch: bool,
    withheld: bool,
    waiting: Option<WaitingHead>,
    /// Cosignatures did not come within `WITNESS_GIVE_UP_MS`.
    not_witnessed: bool,
    /// When recent short connections ended (at most `MAX_SHORT_CONNECTIONS`).
    short_connections: VecDeque<u64>,
    counts: ChannelCounts,
}

impl ChannelReader {
    /// The verifier as persisted, or a new one (no state, another channel
    /// root, or a snapshot that does not load: the public log is read
    /// again from leaf 0).
    pub(crate) fn load(trust: ChannelTrust, config: &ChannelConfig, record: Option<&ChannelRecord>) -> Result<Self> {
        Self::load_at(trust, config.feed_id, config.cosignatures_url.clone(), None, MAX_CHANNEL_POSTS, record)
    }

    /// A reader of the log `log` or, with `None`, of the default channel.
    pub(crate) fn load_at(
        trust: ChannelTrust,
        feed_id: u32,
        cosignatures_url: String,
        log: Option<ChannelId>,
        max_posts: usize,
        record: Option<&ChannelRecord>,
    ) -> Result<Self> {
        let restored = record.and_then(|r| {
            let bytes = B64.decode(&r.verifier).ok()?;
            ChannelVerifier::restore(trust.clone(), &bytes).ok().map(|v| (v, r.clone()))
        });
        let (verifier, record) = match restored {
            Some(found) => found,
            None => (ChannelVerifier::new(trust)?, ChannelRecord::default()),
        };
        Ok(Self {
            feed_id,
            log,
            cosignatures_url,
            max_posts,
            verifier,
            record,
            open: false,
            refetch: false,
            withheld: false,
            waiting: None,
            not_witnessed: false,
            short_connections: VecDeque::new(),
            counts: ChannelCounts::default(),
        })
    }

    fn note_short_connection(&mut self, now: u64) {
        if self.short_connections.len() >= MAX_SHORT_CONNECTIONS {
            self.short_connections.pop_front();
        }
        self.short_connections.push_back(now);
    }

    pub(crate) fn record(&self) -> Result<ChannelRecord> {
        Ok(ChannelRecord { verifier: B64.encode(self.verifier.snapshot()?), ..self.record.clone() })
    }

    pub(crate) fn counts(&self) -> ChannelCounts {
        let v = self.verifier.diagnostics();
        ChannelCounts {
            refused_updates: v.refused_updates,
            rejected_entries: v.rejected_entries,
            withdrawn: v.withdrawn,
            split_views: v.split_views,
            ..self.counts
        }
    }

    /// Takes in the events of a verified update; true when posts changed.
    fn apply(&mut self, events: Vec<ChannelEvent>) -> (bool, bool) {
        let (mut changed, mut rejected) = (false, false);
        let posts = &mut self.record.posts;
        for event in events {
            match event {
                ChannelEvent::Genesis { name, description, .. } => {
                    self.record.name = Some(name.as_str().to_owned());
                    self.record.description = Some(description.as_str().to_owned());
                    changed = true;
                }
                ChannelEvent::Post { index, moderator, day, reply_to, text, .. } => {
                    let author = self.verifier.moderator_name(&moderator).map(|n| n.as_str().to_owned()).unwrap_or_default();
                    posts.push(ChannelPostRecord { index, moderator: moderator.0, author, day, reply_to, text: text.as_str().to_owned(), removed: None });
                    changed = true;
                }
                ChannelEvent::Retracted { target, by_root, .. } => {
                    if let Some(p) = posts.iter_mut().find(|p| p.index == target) {
                        p.removed = Some(if by_root { ChannelRemoval::Owner } else { ChannelRemoval::Moderator });
                        changed = true;
                    }
                }
                ChannelEvent::Withdrawn { index } => {
                    let before = posts.len();
                    posts.retain(|p| p.index != index);
                    changed |= posts.len() != before;
                }
                ChannelEvent::Restored { index } => {
                    if let Some(p) = posts.iter_mut().find(|p| p.index == index) {
                        p.removed = None;
                        changed = true;
                    }
                }
                ChannelEvent::Rejected { .. } => rejected = true,
                // A sealed entry is not a post: a public channel shows
                // nothing for it.
                ChannelEvent::ModeratorCertified { .. } | ChannelEvent::ModeratorRevoked { .. } | ChannelEvent::Sealed { .. } => {}
            }
        }
        if posts.len() > self.max_posts {
            let excess = posts.len() - self.max_posts;
            posts.drain(..excess);
            self.counts.posts_evicted += excess as u64;
        }
        (changed, rejected)
    }
}

/// An open reader connection, kept outside the [`Client`] like the feed
/// connection.
pub struct ChannelConn {
    socket: Box<dyn Socket>,
    /// The log read (`None`: the default channel).
    pub log: Option<ChannelId>,
    pub subscribed: Subscribed,
    /// First leaf this connection sends: where we asked to start, or the
    /// head when that is beyond.
    pub start: u64,
    /// Leaves received and not yet covered by a verified head.
    leaves: BTreeMap<u64, Vec<u8>>,
    opened_ms: u64,
    /// `sync_channel` asked for a reconnection.
    pub(super) broken: bool,
}

impl ChannelConn {
    /// Next frame (`Ok(None)`: closed by the server).
    pub async fn recv(&mut self, timeout_ms: u64) -> Result<Option<Vec<u8>>> {
        self.socket.recv(timeout_ms).await
    }

    /// Leaves waiting for a head.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.leaves.len()
    }
}

fn post_view(p: &ChannelPostRecord, mine: Option<[u8; 32]>) -> ChannelPostView {
    ChannelPostView {
        index: p.index,
        author: p.author.clone(),
        moderator: B64URL.encode(p.moderator),
        day: Day(p.day),
        reply_to: p.reply_to,
        text: if p.removed.is_some() { String::new() } else { p.text.clone() },
        removed: p.removed,
        mine: mine == Some(p.moderator),
    }
}

impl Client {
    pub(crate) fn reader_at(&self, log: Option<&ChannelId>) -> Result<&ChannelReader> {
        match log {
            None => self.channel.as_ref(),
            Some(id) => self.followed.iter().find(|r| r.log.as_ref() == Some(id)),
        }
        .ok_or(CoreError::NotFound)
    }

    pub(crate) fn reader_at_mut(&mut self, log: Option<&ChannelId>) -> Result<&mut ChannelReader> {
        match log {
            None => self.channel.as_mut(),
            Some(id) => self.followed.iter_mut().find(|r| r.log.as_ref() == Some(id)),
        }
        .ok_or(CoreError::NotFound)
    }

    /// The default channel. `NotFound` when the configuration has none.
    pub fn channel_status(&self) -> Result<ChannelStatusView> {
        self.channel_status_of(None)
    }

    /// The default channel (`None`) or a followed one.
    pub fn channel_status_of(&self, log: Option<&ChannelId>) -> Result<ChannelStatusView> {
        let r = self.reader_at(log)?;
        let health = if r.record.split_view {
            ChannelHealth::SplitView
        } else if r.withheld {
            ChannelHealth::Withheld
        } else if r.not_witnessed {
            ChannelHealth::NotWitnessed
        } else if r.waiting.is_some() {
            ChannelHealth::AwaitingWitnesses
        } else if r.verifier.head().is_some() && self.now().saturating_sub(r.record.witnessed_ms) > CHANNEL_FRESH_MS {
            ChannelHealth::Stale
        } else {
            ChannelHealth::Ok
        };
        Ok(ChannelStatusView {
            channel: B64URL.encode(r.verifier.channel().0),
            name: r.record.name.clone(),
            description: r.record.description.clone(),
            open: r.open,
            health,
            tree_size: r.verifier.tree_size(),
            head_time_ms: r.verifier.head().map(|h| h.time_ms),
            posts: u32::try_from(r.record.posts.len()).unwrap_or(u32::MAX),
        })
    }

    /// Up to `limit` posts with an index below `before` (all when absent),
    /// oldest first.
    pub fn channel_posts(&self, before: Option<u64>, limit: u32) -> Result<ChannelPage> {
        self.channel_posts_of(None, before, limit)
    }

    /// [`Self::channel_posts`] of the default channel (`None`) or a followed one.
    pub fn channel_posts_of(&self, log: Option<&ChannelId>, before: Option<u64>, limit: u32) -> Result<ChannelPage> {
        let posts = &self.reader_at(log)?.record.posts;
        let end = before.map_or(posts.len(), |b| posts.partition_point(|p| p.index < b));
        let start = end.saturating_sub(limit.clamp(1, MAX_CHANNEL_PAGE) as usize);
        let mine = log.and_then(|id| self.own_channel(id)).map(|o| crate::sig::MlDsa44Key::from_seed(&o.moderator_seed).key_id());
        Ok(ChannelPage {
            posts: posts[start..end].iter().map(|p| post_view(p, mine)).collect(),
            before: (start > 0).then(|| posts[start].index),
        })
    }

    /// Opens a reader connection from the first leaf not verified yet: the
    /// Poste sends what was posted since, then new posts while it stays
    /// open. Costs one subscription token.
    ///
    /// # Errors
    /// `NotFound` without a channel, `State` while a split view is not
    /// acknowledged, `NoToken`, network errors (`Network` without spending
    /// a token when too many connections ended early).
    pub async fn open_channel(&mut self) -> Result<ChannelConn> {
        self.open_channel_of(None).await
    }

    /// [`Self::open_channel`] of the default channel (`None`) or a
    /// followed one (`LOG_SUBSCRIBE`, also one subscription token).
    pub async fn open_channel_of(&mut self, log: Option<&ChannelId>) -> Result<ChannelConn> {
        let log = log.copied();
        let now = self.now();
        let r = self.reader_at_mut(log.as_ref())?;
        if r.record.split_view {
            return Err(CoreError::State("channel split view not acknowledged"));
        }
        r.short_connections.retain(|&at| now.saturating_sub(at) < SHORT_CONNECTION_WINDOW_MS);
        if r.short_connections.len() >= MAX_SHORT_CONNECTIONS {
            r.counts.reconnects_deferred += 1;
            return Err(CoreError::Network("channel reconnects too often"));
        }
        let (feed_id, from) = (r.feed_id, r.verifier.tree_size());
        let token = self.take_token(Context::Subscribe).await?;
        let connected = match self.platform.connect(&self.config.poste_feed_url).await {
            Ok(mut socket) => match subscribe(socket.as_mut(), feed_id, log.as_ref(), from, &token).await {
                Ok(v) => Ok((socket, v)),
                Err(e) => {
                    socket.close().await;
                    Err(e)
                }
            },
            Err(e) => Err(e),
        };
        let (socket, (subscribed, rest)) = match connected {
            Ok(v) => v,
            Err(e) => {
                let now = self.now();
                self.reader_at_mut(log.as_ref())?.note_short_connection(now);
                return Err(e);
            }
        };
        let start = from.min(subscribed.head_seq);
        let mut conn = ChannelConn { socket, log, subscribed, start, leaves: BTreeMap::new(), opened_ms: now, broken: false };
        self.reader_at_mut(log.as_ref())?.open = true;
        if let Some(frame) = rest {
            if self.channel_frame(&mut conn, &frame).await? == FeedStatus::Reconnect {
                conn.broken = true;
                self.close_channel(conn).await;
                return Err(CoreError::Network("channel refused"));
            }
        }
        Ok(conn)
    }

    /// Closes the reader connection: nothing more is pushed.
    pub async fn close_channel(&mut self, mut conn: ChannelConn) {
        conn.socket.close().await;
        let now = self.now();
        if let Ok(r) = self.reader_at_mut(conn.log.as_ref()) {
            r.open = false;
            if conn.broken && now.saturating_sub(conn.opened_ms) < SHORT_CONNECTION_MS {
                r.note_short_connection(now);
            }
        }
    }

    /// Processes the reader connection until it is silent for `idle_ms`.
    /// `Reconnect`: close it and open a new one (after a backoff), which
    /// fetches any leaf that was missing.
    pub async fn sync_channel(&mut self, conn: &mut ChannelConn, idle_ms: u64) -> Result<FeedStatus> {
        let status = self.sync_channel_frames(conn, idle_ms).await?;
        conn.broken |= status == FeedStatus::Reconnect;
        Ok(status)
    }

    async fn sync_channel_frames(&mut self, conn: &mut ChannelConn, idle_ms: u64) -> Result<FeedStatus> {
        let mut idle_until = self.now().saturating_add(idle_ms);
        loop {
            if self.retry_waiting_head(conn).await? == FeedStatus::Reconnect {
                return Ok(FeedStatus::Reconnect);
            }
            let now = self.now();
            if now >= idle_until {
                return Ok(FeedStatus::Continue);
            }
            let retry = self.reader_at(conn.log.as_ref())?.waiting.as_ref().map(|w| w.retry_at_ms.saturating_sub(now));
            let wait = retry.map_or(idle_until - now, |r| r.min(idle_until - now));
            match conn.recv(wait.max(1)).await {
                Ok(Some(frame)) => {
                    if self.channel_frame(conn, &frame).await? == FeedStatus::Reconnect {
                        return Ok(FeedStatus::Reconnect);
                    }
                    idle_until = self.now().saturating_add(idle_ms);
                }
                Ok(None) => return Ok(FeedStatus::Reconnect),
                Err(CoreError::Timeout) => self.check_revocations(),
                Err(e) if super::messaging::is_transport(&e) => return Ok(FeedStatus::Reconnect),
                Err(e) => return Err(e),
            }
        }
    }

    /// The channel owner handed the revocation of `moderator` to the Poste
    /// at `issued_ms`: [`Client::check_revocations`] raises
    /// `channel-revocation-withheld` if the log does not show it within
    /// [`CHANNEL_FRESH_MS`].
    ///
    /// # Errors
    /// `NotFound` without a channel, `Invalid` beyond [`MAX_MODERATORS`]
    /// waiting revocations.
    pub fn channel_expect_revocation(&mut self, moderator: [u8; 32], issued_ms: u64) -> Result<()> {
        self.channel_expect_revocation_of(None, moderator, issued_ms)
    }

    pub(crate) fn channel_expect_revocation_of(&mut self, log: Option<&ChannelId>, moderator: [u8; 32], issued_ms: u64) -> Result<()> {
        let r = self.reader_at_mut(log)?;
        let list = &mut r.record.expected_revocations;
        if list.iter().any(|e| e.moderator == moderator) {
            return Ok(());
        }
        if list.len() >= MAX_MODERATORS {
            return Err(CoreError::Invalid);
        }
        list.push(ExpectedRevocation { moderator, issued_ms, alarmed: false });
        self.dirty = true;
        Ok(())
    }

    /// When [`Self::check_revocations`] raises the alarm for a revocation
    /// still missing, or forgets one the log has now.
    pub(super) fn channel_due_at(&self, due: &mut impl FnMut(u64)) {
        for r in self.channel.iter().chain(&self.followed) {
            for e in &r.record.expected_revocations {
            if r.verifier.revoked(&ModeratorId(e.moderator)) {
                due(self.now());
            } else if !e.alarmed {
                due(e.issued_ms.saturating_add(CHANNEL_FRESH_MS + 1));
            }
            }
        }
    }

    /// Forgets the revocations seen in the verified log and raises the
    /// alarm (once each) for those still missing [`CHANNEL_FRESH_MS`] after
    /// they were handed over, whether newer heads came without them or no
    /// fresh head came at all.
    pub fn check_revocations(&mut self) {
        let now = self.now();
        let mut raise = false;
        for r in self.channel.iter_mut().chain(self.followed.iter_mut()) {
            let before = r.record.expected_revocations.len();
            let verifier = &r.verifier;
            r.record.expected_revocations.retain(|e| !verifier.revoked(&ModeratorId(e.moderator)));
            for e in &mut r.record.expected_revocations {
                if !e.alarmed && now.saturating_sub(e.issued_ms) > CHANNEL_FRESH_MS {
                    e.alarmed = true;
                    raise = true;
                }
            }
            if r.record.expected_revocations.len() != before {
                self.dirty = true;
            }
        }
        if raise {
            self.dirty = true;
        }
        if raise {
            self.alarm(Alarm::ChannelRevocationWithheld);
        }
    }

    /// The user acknowledged the split view: which log was true cannot be
    /// told, so the channel is read again from leaf 0 on the next open.
    pub fn acknowledge_channel_split_view(&mut self) -> Result<()> {
        self.acknowledge_channel_split_view_of(None)
    }

    /// [`Self::acknowledge_channel_split_view`] of the default channel
    /// (`None`) or a followed one.
    pub fn acknowledge_channel_split_view_of(&mut self, log: Option<&ChannelId>) -> Result<()> {
        let r = self.reader_at(log)?;
        if !r.record.split_view {
            return Ok(());
        }
        let (trust, feed_id, url, max_posts, counts) =
            (r.verifier.trust().clone(), r.feed_id, r.cosignatures_url.clone(), r.max_posts, r.counts);
        let mut fresh = ChannelReader::load_at(trust, feed_id, url, log.copied(), max_posts, None)?;
        fresh.counts = counts;
        *self.reader_at_mut(log)? = fresh;
        self.dirty = true;
        self.push_event(ClientEvent::ChannelUpdated);
        Ok(())
    }

    /// Asks again for the cosignatures of the kept head once its delay
    /// passed, or gives up on it after `WITNESS_GIVE_UP_MS`.
    /// Time left before the reader asks again for the cosignatures of its
    /// kept head.
    pub(super) fn channel_head_retry_ms(&self, log: Option<&ChannelId>) -> Option<u64> {
        let now = self.now();
        self.reader_at(log).ok()?.waiting.as_ref().map(|w| w.retry_at_ms.saturating_sub(now))
    }

    pub(super) async fn retry_waiting_head(&mut self, conn: &mut ChannelConn) -> Result<FeedStatus> {
        let now = self.now();
        let r = self.reader_at_mut(conn.log.as_ref())?;
        let Some(w) = r.waiting.as_mut() else {
            return Ok(FeedStatus::Continue);
        };
        if now < w.retry_at_ms {
            return Ok(FeedStatus::Continue);
        }
        let give_up_at = w.since_ms.saturating_add(WITNESS_GIVE_UP_MS);
        if now >= give_up_at {
            r.waiting = None;
            r.not_witnessed = true;
            r.counts.witness_timeouts += 1;
            self.alarm(Alarm::ChannelNotWitnessed);
            self.push_event(ClientEvent::ChannelUpdated);
            return Ok(FeedStatus::Continue);
        }
        w.delay_ms = (w.delay_ms * 2).min(WITNESS_RETRY_MAX_MS);
        w.retry_at_ms = now.saturating_add(w.delay_ms).min(give_up_at);
        let body = w.body.clone();
        self.channel_head(conn, &body).await
    }

    pub(super) async fn channel_frame(&mut self, conn: &mut ChannelConn, frame: &[u8]) -> Result<FeedStatus> {
        let Ok(parsed) = decode_message(frame, Direction::ServerToClient) else {
            return Ok(FeedStatus::Reconnect);
        };
        let records: Vec<(u8, Vec<u8>)> = parsed.records().map(|r| (r.op, r.body.to_vec())).collect();
        for (code, body) in records {
            let status = match code {
                op::ITEM => self.channel_item(conn, &body)?,
                op::CHECKPOINT => self.channel_head(conn, &body).await?,
                op::PONG | op::SUBSCRIBED => FeedStatus::Continue,
                _ => FeedStatus::Reconnect,
            };
            if status == FeedStatus::Reconnect {
                return Ok(status);
            }
        }
        Ok(FeedStatus::Continue)
    }

    fn channel_item(&mut self, conn: &mut ChannelConn, body: &[u8]) -> Result<FeedStatus> {
        let r = self.reader_at_mut(conn.log.as_ref())?;
        r.counts.items += 1;
        let channel = r.verifier.channel();
        let leaf = Item::decode(body).ok().filter(|item| item.label == channel.0 && item.seq >= r.verifier.tree_size()).and_then(|item| {
            let envelope: &[u8; LEAF_MAX_LEN] = item.envelope.try_into().ok()?;
            leaf_of_envelope(envelope).ok().map(|leaf| (item.seq, leaf.to_vec()))
        });
        let Some((index, leaf)) = leaf else {
            r.counts.ignored_items += 1;
            return Ok(FeedStatus::Continue);
        };
        if conn.leaves.len() >= MAX_UPDATE_LEAVES && !conn.leaves.contains_key(&index) {
            r.counts.ignored_items += 1;
            return Ok(FeedStatus::Reconnect);
        }
        conn.leaves.insert(index, leaf);
        Ok(FeedStatus::Continue)
    }

    async fn channel_cosignatures(&self, url: &str, log: Option<&ChannelId>, size: u64) -> Vec<Vec<u8>> {
        let query = log.map_or(String::new(), |id| format!("&channel={}", hex::encode(id.0)));
        let Ok(answer) = super::transport::http_get(self.platform.as_ref(), &format!("{url}?size={size}{query}")).await else {
            return Vec::new();
        };
        let Ok(list) = serde_json::from_slice::<Vec<String>>(&answer) else {
            return Vec::new();
        };
        list.iter().take(MAX_COSIGNATURES).filter_map(|c| B64.decode(c).ok()).collect()
    }

    async fn channel_head(&mut self, conn: &mut ChannelConn, body: &[u8]) -> Result<FeedStatus> {
        let log = conn.log;
        let r = self.reader_at(log.as_ref())?;
        let Ok(cp) = ChannelCheckpoint::from_wire(&r.verifier.channel(), r.feed_id, body) else {
            return Ok(FeedStatus::Reconnect);
        };
        let encoded = cp.encode();
        if r.verifier.head().is_some_and(|h| h.encode() == encoded) {
            return Ok(FeedStatus::Continue);
        }
        let old = r.verifier.tree_size();
        let leaves: Vec<Vec<u8>> = (old..cp.tree_size).map_while(|i| conn.leaves.get(&i).cloned()).collect();
        let url = r.cosignatures_url.clone();
        let cosignatures = self.channel_cosignatures(&url, log.as_ref(), cp.tree_size).await;
        let now = self.now();
        let r = self.reader_at_mut(log.as_ref())?;
        let outcome = r.verifier.update_at(&ChannelUpdate { checkpoint: &encoded, cosignatures: &cosignatures, leaves: &leaves }, now);
        match outcome {
            Ok((events, witnessed_ms)) => {
                r.record.witnessed_ms = r.record.witnessed_ms.max(witnessed_ms);
                conn.leaves = conn.leaves.split_off(&cp.tree_size);
                r.refetch = false;
                r.withheld = false;
                let health_changed = r.not_witnessed || r.waiting.as_ref().is_some_and(|w| w.tree_size <= cp.tree_size);
                if health_changed {
                    r.waiting = None;
                    r.not_witnessed = false;
                }
                let (changed, rejected) = r.apply(events);
                self.dirty = true;
                if changed || health_changed {
                    self.push_event(ClientEvent::ChannelUpdated);
                }
                if rejected {
                    self.alarm(Alarm::ChannelEntryRejected);
                }
                self.check_revocations();
                Ok(FeedStatus::Continue)
            }
            Err(ChannelFault::Stale) => {
                r.counts.stale += 1;
                Ok(FeedStatus::Continue)
            }
            Err(ChannelFault::Withheld) if !r.refetch => {
                r.refetch = true;
                Ok(FeedStatus::Reconnect)
            }
            Err(ChannelFault::Withheld) => {
                if !r.withheld {
                    r.withheld = true;
                    self.alarm(Alarm::ChannelWithheld);
                }
                Ok(FeedStatus::Continue)
            }
            Err(ChannelFault::NotWitnessed) => {
                r.counts.unwitnessed += 1;
                match r.waiting.as_mut() {
                    Some(w) => {
                        if cp.tree_size > w.tree_size {
                            w.body = body.to_vec();
                            w.tree_size = cp.tree_size;
                        }
                    }
                    // After giving up, later heads are still checked as
                    // they come, but not asked again.
                    None if r.not_witnessed => {}
                    None => {
                        r.waiting = Some(WaitingHead {
                            body: body.to_vec(),
                            tree_size: cp.tree_size,
                            since_ms: now,
                            retry_at_ms: now.saturating_add(WITNESS_RETRY_MS),
                            delay_ms: WITNESS_RETRY_MS,
                        });
                        self.push_event(ClientEvent::ChannelUpdated);
                    }
                }
                Ok(FeedStatus::Continue)
            }
            Err(ChannelFault::SplitView | ChannelFault::Rollback | ChannelFault::LeavesMismatch) => {
                if !r.record.split_view {
                    r.record.split_view = true;
                    self.dirty = true;
                    self.alarm(Alarm::ChannelSplitView);
                }
                Ok(FeedStatus::Reconnect)
            }
            Err(_) => Ok(FeedStatus::Reconnect),
        }
    }
}

/// `HELLO`/`WELCOME`, then `SUBSCRIBE` to the default channel (`log`
/// `None`) or `LOG_SUBSCRIBE` to one log, from leaf `from`. Records after
/// `SUBSCRIBED` in its message are returned whole.
async fn subscribe(socket: &mut dyn Socket, feed_id: u32, log: Option<&ChannelId>, from: u64, token: &[u8]) -> Result<(Subscribed, Option<Vec<u8>>)> {
    socket.send(hello_message(Plane::Poste)?).await?;
    let frame = socket.recv(HANDSHAKE_TIMEOUT_MS).await?.ok_or(CoreError::Network("closed during handshake"))?;
    parse_welcome(&frame)?;
    let mut builder = MessageBuilder::new(Direction::ClientToServer);
    match log {
        None => {
            let mut body = [0u8; SUBSCRIBE_LEN];
            Subscribe { feed_id, mode: SUBSCRIBE_CHANNEL, slot: 0, from_seq: from, token }.encode(&mut body)?;
            builder.push(op::SUBSCRIBE, Flags::must_understand(), 1, &body)?;
        }
        Some(id) => {
            let mut body = [0u8; LOG_SUBSCRIBE_LEN];
            LogSubscribe { log: &id.0, from_seq: from, token }.encode(&mut body)?;
            builder.push(op::LOG_SUBSCRIBE, Flags::must_understand(), 1, &body)?;
        }
    }
    socket.send(builder.finish()?).await?;
    let frame = socket.recv(HANDSHAKE_TIMEOUT_MS).await?.ok_or(CoreError::Network("closed during subscription"))?;
    let parsed = decode_message(&frame, Direction::ServerToClient)?;
    let first = parsed.first().ok_or(CoreError::Invalid)?;
    match first.op {
        op::SUBSCRIBED if first.rid == 1 => {
            let subscribed = Subscribed::decode(first.body)?;
            Ok((subscribed, (parsed.len() > 1).then(|| frame.clone())))
        }
        op::ERROR => Err(CoreError::Remote(ErrorBody::decode(first.body)?.code)),
        _ => Err(CoreError::Invalid),
    }
}

/// User-created channels one account follows at most. Each keeps its
/// verifier snapshot and up to [`MAX_FOLLOWED_POSTS`] posts in the state:
/// at the text limit about 0.5 MB a channel in the worst case.
pub const MAX_FOLLOWED_CHANNELS: usize = 64;
/// Posts kept per followed channel; older ones are dropped (counted).
pub const MAX_FOLLOWED_POSTS: usize = 500;
/// Channels whose keys this account holds (created or moderated).
pub const MAX_OWN_CHANNELS: usize = 64;
/// Days a moderator certificate is valid.
const MODERATOR_DAYS: u32 = 365;

/// A followed channel as persisted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FollowedChannel {
    pub id: [u8; 32],
    pub root: [u8; 32],
    pub record: ChannelRecord,
}

/// Keys this account holds for one channel: the root (its creator) and
/// one moderator key with its next sequence number.
#[derive(Clone, Serialize, Deserialize)]
pub struct OwnChannel {
    pub id: [u8; 32],
    /// `IdentityKey::to_bytes`, for the creator only.
    pub root: Option<Vec<u8>>,
    pub moderator_seed: [u8; 32],
    pub next_seq: u64,
}

fn user_trust<'a>(config: &'a super::ClientConfig, keys: &super::Keys, root: [u8; 32]) -> Result<(ChannelTrust, &'a super::UserChannelsConfig)> {
    let user = config.user_channels.as_ref().ok_or(CoreError::NotFound)?;
    let witnesses = config.witnesses.iter().map(|w| crate::sig::MlDsa65Public::from_bytes(&B64.decode(w.trim()).map_err(|_| CoreError::Invalid)?)).collect::<Result<Vec<_>>>()?;
    let threshold = usize::try_from(user.witness_threshold).map_err(|_| CoreError::Invalid)?;
    Ok((ChannelTrust { root, checkpoint_key: keys.checkpoint.clone(), witnesses, threshold }, user))
}

fn followed_reader(config: &super::ClientConfig, keys: &super::Keys, id: ChannelId, root: [u8; 32], record: Option<&ChannelRecord>) -> Result<ChannelReader> {
    if ChannelId::of_root(&root) != id {
        return Err(CoreError::Invalid);
    }
    let (trust, user) = user_trust(config, keys, root)?;
    ChannelReader::load_at(trust, user.feed_id, user.cosignatures_url.clone(), Some(id), MAX_FOLLOWED_POSTS, record)
}

/// Readers of the followed channels of a stored state. Without the
/// `userChannels` configuration none is read (they stay stored).
pub(crate) fn load_followed(config: &super::ClientConfig, keys: &super::Keys, stored: &[FollowedChannel]) -> Result<Vec<ChannelReader>> {
    if config.user_channels.is_none() {
        return Ok(Vec::new());
    }
    stored.iter().take(MAX_FOLLOWED_CHANNELS).map(|f| followed_reader(config, keys, ChannelId(f.id), f.root, Some(&f.record))).collect()
}

pub(crate) fn save_followed(readers: &[ChannelReader], out: &mut Vec<FollowedChannel>) -> Result<()> {
    if readers.is_empty() && !out.is_empty() {
        // Not read in this configuration: kept as stored.
        return Ok(());
    }
    *out = readers
        .iter()
        .filter_map(|r| r.log.map(|id| (id, r)))
        .map(|(id, r)| Ok(FollowedChannel { id: id.0, root: r.verifier.trust().root, record: r.record()? }))
        .collect::<Result<_>>()?;
    Ok(())
}

/// The base64url spelling of a channel id (links, the API).
#[must_use]
pub fn channel_id_text(id: &ChannelId) -> String {
    B64URL.encode(id.0)
}

/// The id named by a channel link (`https://<server>/ch/#channel=<id>`)
/// or by the bare base64url id. One spelling only.
pub fn parse_channel_link(link: &str) -> Result<ChannelId> {
    let text = link.trim();
    let encoded = match text.split_once("#channel=") {
        Some((head, id)) if head.starts_with("https://") || head.starts_with("http://") => id,
        Some(_) => return Err(CoreError::Invalid),
        None => text,
    };
    let bytes = B64URL.decode(encoded).map_err(|_| CoreError::Invalid)?;
    let id: [u8; 32] = bytes.try_into().map_err(|_| CoreError::Invalid)?;
    if B64URL.encode(id) != encoded {
        return Err(CoreError::Invalid);
    }
    Ok(ChannelId(id))
}

impl Client {
    /// The link that opens a channel: `https://<server>/ch/#channel=<id>`.
    pub fn channel_link(&self, id: &ChannelId) -> Result<String> {
        let user = self.config.user_channels.as_ref().ok_or(CoreError::NotFound)?;
        let (scheme, rest) = user.root_url.split_once("://").ok_or(CoreError::Invalid)?;
        let host = rest.split('/').next().ok_or(CoreError::Invalid)?;
        Ok(format!("{scheme}://{host}/ch/#channel={}", B64URL.encode(id.0)))
    }

    /// The followed channels, in the order they were followed.
    #[must_use]
    pub fn followed_channels(&self) -> Vec<ChannelStatusView> {
        self.followed.iter().filter_map(|r| self.channel_status_of(r.log.as_ref()).ok()).collect()
    }

    /// Follows the channel a link names: its root key comes from the Poste
    /// and must hash to the id (a Poste cannot swap it). Nothing is read
    /// until [`Self::open_channel_of`].
    ///
    /// # Errors
    /// `Invalid` for a bad link or a root that does not match, `NotFound`
    /// when the server has no user channels or no such log, `TooLarge` at
    /// [`MAX_FOLLOWED_CHANNELS`].
    pub async fn follow_channel(&mut self, link: &str) -> Result<ChannelId> {
        let id = parse_channel_link(link)?;
        if self.followed.iter().any(|r| r.log == Some(id)) {
            return Ok(id);
        }
        if self.followed.len() >= MAX_FOLLOWED_CHANNELS {
            return Err(CoreError::TooLarge);
        }
        let root = match self.own_channel(&id).and_then(|o| o.root.as_ref()) {
            Some(secret) => crate::sig::IdentityKey::from_bytes(secret)?.public(),
            None => self.fetch_channel_root(&id).await?,
        };
        self.follow_root(id, root)
    }

    fn follow_root(&mut self, id: ChannelId, root: [u8; 32]) -> Result<ChannelId> {
        let reader = followed_reader(&self.config, &self.keys, id, root, None)?;
        self.followed.push(reader);
        self.dirty = true;
        self.push_event(ClientEvent::ChannelUpdated);
        Ok(id)
    }

    async fn fetch_channel_root(&self, id: &ChannelId) -> Result<[u8; 32]> {
        let user = self.config.user_channels.as_ref().ok_or(CoreError::NotFound)?;
        let url = format!("{}?channel={}", user.root_url, hex::encode(id.0));
        let answer = super::transport::http_get(self.platform.as_ref(), &url).await?;
        let text: String = serde_json::from_slice(&answer).map_err(|_| CoreError::Invalid)?;
        let root: [u8; 32] = B64.decode(text.trim()).map_err(|_| CoreError::Invalid)?.try_into().map_err(|_| CoreError::Invalid)?;
        if ChannelId::of_root(&root) != *id {
            return Err(CoreError::Invalid);
        }
        Ok(root)
    }

    /// Stops following a channel and forgets its posts. Keys held for it
    /// stay (export them first to give them up).
    pub fn unfollow_channel(&mut self, id: &ChannelId) -> Result<()> {
        let before = self.followed.len();
        self.followed.retain(|r| r.log.as_ref() != Some(id));
        if self.followed.len() == before {
            return Err(CoreError::NotFound);
        }
        self.dirty = true;
        self.push_event(ClientEvent::ChannelUpdated);
        Ok(())
    }

    fn own_channel(&self, id: &ChannelId) -> Option<&OwnChannel> {
        self.state.ext.own_channels.iter().find(|o| o.id == id.0)
    }

    /// Whether this account holds the root key (`true`) or a moderator key
    /// (`false`) of a channel; `None`: neither.
    #[must_use]
    pub fn channel_role(&self, id: &ChannelId) -> Option<bool> {
        self.own_channel(id).map(|o| o.root.is_some())
    }

    async fn log_append(&mut self, root: &[u8; 32], context: Context, entry: &crate::channel::SignedEntry) -> Result<qxp_wire::body::ChannelAppendAck> {
        let token = self.take_token(context).await?;
        let bytes = entry.encode();
        let mut body = Box::new([0u8; qxp_wire::body::LOG_APPEND_MAX_LEN]);
        let n = qxp_wire::body::LogAppend { root, token: &token, entry: &bytes }.encode(&mut body)?;
        let response = self.poste_call_once(op::LOG_APPEND, &body[..n]).await?;
        if response.op != op::CHANNEL_APPEND_ACK {
            return Err(CoreError::Invalid);
        }
        Ok(qxp_wire::body::ChannelAppendAck::decode(&response.body)?)
    }

    /// Creates a channel: a new root key and moderator key, the genesis
    /// (paid with a `channel-create` token) and the moderator's
    /// certificate, then follows it. `listed`: the server names it in its
    /// public list; otherwise only the link finds it.
    ///
    /// # Errors
    /// `Invalid` for a name or description out of bounds, `NotFound`
    /// without user channels, `NoToken` once the day's two creations are
    /// used, `Remote(Quota)` when the server holds its limit of channels.
    pub async fn create_channel(&mut self, name: &str, description: &str, listed: bool) -> Result<ChannelId> {
        use crate::channel::{ChannelText, DisplayName, EntryBody, Genesis, ModeratorCert, SignedEntry};
        if self.config.user_channels.is_none() {
            return Err(CoreError::NotFound);
        }
        if self.state.ext.own_channels.len() >= MAX_OWN_CHANNELS || self.followed.len() >= MAX_FOLLOWED_CHANNELS {
            return Err(CoreError::TooLarge);
        }
        let name = DisplayName::new(name.into()).map_err(|_| CoreError::Invalid)?;
        let description = ChannelText::new(description.into()).map_err(|_| CoreError::Invalid)?;
        let root = crate::sig::IdentityKey::generate()?;
        let moderator = crate::sig::MlDsa44Key::generate()?;
        let id = ChannelId::of_root(&root.public());
        let today = self.today();
        let genesis = SignedEntry::sign_root(EntryBody::Genesis(Genesis { created_day: today, name: name.clone(), description, listed }), &root)?;
        let cert = ModeratorCert {
            public: moderator.public(),
            serial: 1,
            not_before_day: today.saturating_sub(1),
            not_after_day: today + MODERATOR_DAYS,
            display_name: name,
        };
        let cert = SignedEntry::sign_root(EntryBody::ModeratorCert(Box::new(cert)), &root)?;
        // Keys first: a creation that fails half way can be finished.
        self.state.ext.own_channels.push(OwnChannel { id: id.0, root: Some(root.to_bytes().to_vec()), moderator_seed: *moderator.seed(), next_seq: 1 });
        self.dirty = true;
        let public = root.public();
        self.log_append(&public, Context::ChannelCreate, &genesis).await?;
        self.log_append(&public, Context::Deposit, &cert).await?;
        self.follow_root(id, public)?;
        Ok(id)
    }

    fn channel_root_of(&self, id: &ChannelId) -> Result<[u8; 32]> {
        Ok(self.reader_at(Some(id))?.verifier.trust().root)
    }

    fn root_key(&self, id: &ChannelId) -> Result<crate::sig::IdentityKey> {
        let secret = self.own_channel(id).and_then(|o| o.root.as_ref()).ok_or(CoreError::State("no key for this channel"))?;
        crate::sig::IdentityKey::from_bytes(secret)
    }

    /// Posts `text` under this account's moderator key. Returns the
    /// post's leaf index. It shows once the next verified head covers it.
    pub async fn channel_post(&mut self, id: &ChannelId, text: &str, reply_to: Option<u64>) -> Result<u64> {
        use crate::channel::{ChannelText, EntryBody, Post, SignedEntry};
        let own = self.own_channel(id).ok_or(CoreError::State("no key for this channel"))?;
        let key = crate::sig::MlDsa44Key::from_seed(&own.moderator_seed);
        let seq = own.next_seq;
        let text = ChannelText::new(text.into()).map_err(|_| CoreError::Invalid)?;
        let reply_to = reply_to.map(|r| core::num::NonZeroU64::new(r).ok_or(CoreError::Invalid)).transpose()?;
        let post = Post { moderator: ModeratorId(key.key_id()), seq, day: self.today(), reply_to, text };
        let entry = SignedEntry::sign_moderator(EntryBody::Post(post), id, &key)?;
        let root = self.channel_root_of(id)?;
        let ack = self.log_append(&root, Context::Deposit, &entry).await?;
        self.bump_seq(id);
        Ok(ack.first_index)
    }

    fn bump_seq(&mut self, id: &ChannelId) {
        if let Some(o) = self.state.ext.own_channels.iter_mut().find(|o| o.id == id.0) {
            o.next_seq += 1;
            self.dirty = true;
        }
    }

    /// Removes a post: our own with our moderator key, anyone's with the
    /// root key.
    pub async fn channel_retract(&mut self, id: &ChannelId, index: u64) -> Result<()> {
        use crate::channel::{EntryBody, Retract, RootRetract, SignedEntry};
        let own = self.own_channel(id).ok_or(CoreError::State("no key for this channel"))?;
        let key = crate::sig::MlDsa44Key::from_seed(&own.moderator_seed);
        let mine = ModeratorId(key.key_id());
        let author = self.reader_at(Some(id))?.record.posts.iter().find(|p| p.index == index).map(|p| p.moderator).ok_or(CoreError::NotFound)?;
        let root = self.channel_root_of(id)?;
        if author == mine.0 {
            let entry = SignedEntry::sign_moderator(EntryBody::Retract(Retract { moderator: mine, seq: own.next_seq, target: index }), id, &key)?;
            self.log_append(&root, Context::Deposit, &entry).await?;
            self.bump_seq(id);
        } else {
            let entry = SignedEntry::sign_root(EntryBody::RootRetract(RootRetract { target: index }), &self.root_key(id)?)?;
            self.log_append(&root, Context::Deposit, &entry).await?;
        }
        Ok(())
    }

    /// A moderator key of our own for channel `id`, to hand to its owner
    /// (base64url of the ML-DSA-44 public key). Kept with our keys; once
    /// certified, [`Self::channel_post`] posts with it.
    pub fn channel_moderator_key(&mut self, id: &ChannelId) -> Result<String> {
        if let Some(own) = self.own_channel(id) {
            return Ok(B64URL.encode(crate::sig::MlDsa44Key::from_seed(&own.moderator_seed).public()));
        }
        if self.state.ext.own_channels.len() >= MAX_OWN_CHANNELS {
            return Err(CoreError::TooLarge);
        }
        let key = crate::sig::MlDsa44Key::generate()?;
        self.state.ext.own_channels.push(OwnChannel { id: id.0, root: None, moderator_seed: *key.seed(), next_seq: 1 });
        self.dirty = true;
        Ok(B64URL.encode(key.public()))
    }

    /// Certifies the moderator key `public` (from
    /// [`Self::channel_moderator_key`]) under `name`. Root only.
    pub async fn channel_add_moderator(&mut self, id: &ChannelId, public: &str, name: &str) -> Result<()> {
        use crate::channel::{DisplayName, EntryBody, ModeratorCert, SignedEntry};
        let root = self.root_key(id)?;
        let public: [u8; crate::sig::MLDSA44_PK_LEN] = B64URL.decode(public.trim()).map_err(|_| CoreError::Invalid)?.try_into().map_err(|_| CoreError::Invalid)?;
        crate::sig::MlDsa44Public::from_bytes(&public)?;
        let today = self.today();
        let cert = ModeratorCert {
            public,
            serial: 1,
            not_before_day: today.saturating_sub(1),
            not_after_day: today + MODERATOR_DAYS,
            display_name: DisplayName::new(name.into()).map_err(|_| CoreError::Invalid)?,
        };
        let entry = SignedEntry::sign_root(EntryBody::ModeratorCert(Box::new(cert)), &root)?;
        self.log_append(&root.public(), Context::Deposit, &entry).await?;
        Ok(())
    }

    /// Revokes a moderator, keeping what it posted so far. Root only. The
    /// client then watches the log for it (`channel-revocation-withheld`).
    pub async fn channel_revoke_moderator(&mut self, id: &ChannelId, moderator: [u8; 32]) -> Result<()> {
        use crate::channel::{EntryBody, ModeratorRevoke, RevokeReason, SignedEntry};
        let root = self.root_key(id)?;
        let last_valid_seq = self.reader_at(Some(id))?.verifier.moderator_last_seq(&ModeratorId(moderator)).ok_or(CoreError::NotFound)?;
        let entry = SignedEntry::sign_root(EntryBody::ModeratorRevoke(ModeratorRevoke { moderator: ModeratorId(moderator), last_valid_seq, reason: RevokeReason::Retired }), &root)?;
        self.log_append(&root.public(), Context::Deposit, &entry).await?;
        let now = self.now();
        self.channel_expect_revocation_of(Some(id), moderator, now)
    }

    /// The moderators of a followed channel: base64url id, name, revoked.
    pub fn channel_moderators(&self, id: &ChannelId) -> Result<Vec<crate::model::ChannelModeratorView>> {
        Ok(self
            .reader_at(Some(id))?
            .verifier
            .moderators()
            .into_iter()
            .map(|(m, n, revoked)| crate::model::ChannelModeratorView { moderator: B64URL.encode(m.0), name: n.as_str().to_owned(), revoked })
            .collect())
    }

    /// The channel's root key sealed under `passphrase` (the key file of
    /// `qxp channel`), so the owner can keep it off this device.
    pub fn export_channel_root_key(&self, id: &ChannelId, passphrase: &str) -> Result<Vec<u8>> {
        crate::channel::seal_root(&self.root_key(id)?, passphrase, crate::channel::DEFAULT_COSTS)
    }
}

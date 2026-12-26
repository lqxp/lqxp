//! Guichet flows: OPAQUE registration and login, device-bound sessions
//! bound to the Noise transcript, and token issuance under logged keys
//! only.

use crate::model::Alarm;
use hmac::{Hmac, Mac};
use qxp_wire::{op, Plane};
use sha2::Sha256;

use super::rpc::Rpc;
use super::state::{SessionState, StoredToken};
use super::transport::{day_of, Platform};
use super::Client;
use crate::proto::{self, account_reply, account_request, recovery_request};
use crate::sig::MlDsa44Key;
use crate::tokens::{self, Challenge, Context};
use crate::translog::{self, ConsistencyJson, HeadJson, LogFault};
use crate::{opaque, pow, CoreError, Result};

/// Domain separation of the session binding MAC and session proofs.
pub const SESSION_BIND: &[u8] = b"qxp/session-bind/v1";
pub const SESSION_PROOF: &[u8] = b"qxp/session-proof/v1";
pub const SESSION_ROTATE: &[u8] = b"qxp/session-rotate/v1";
pub const SESSION_END: &[u8] = b"qxp/session-end/v1";
/// Most tokens held per context and day (above the deposit reserve of a
/// 200-message burst, 256).
pub const MAX_TOKENS_PER_DAY: usize = 512;
/// Most tokens per request (the Guichet's bound).
pub const MAX_TOKENS_PER_REQUEST: usize = 32;
/// Longest a log check waits for an entry that may sit in a head not yet
/// cosigned: the server's own witness cosigns on publication, an
/// independent one every 60 s by default (`qxp witness run`).
pub const WITNESS_WAIT_MS: u64 = 75_000;
/// Interval between two log syncs while waiting for a cosignature.
pub const WITNESS_POLL_MS: u64 = 1_000;
/// A token is spent only under the latest key generation of a log view
/// synced at most this long ago (the Poste's own refresh interval). The
/// key id travels in the token: a client still spending an older
/// generation after a rotation would stand out among those that moved on.
pub const TOKEN_KEY_FRESH_MS: u64 = 60_000;
/// Oldest witness time accepted on a log head. Witnesses cosign the
/// current head again every ten minutes even when nothing was logged, so
/// an older view is one the server stopped updating: a rotation logged
/// since would go unseen.
pub const LOG_FRESH_MS: u64 = 3_600_000;

/// Binding MAC of a session key to an OPAQUE login and a Noise channel.
pub fn binding_mac(session_key: &[u8], handshake_hash: &[u8; 32], session_public: &[u8]) -> Result<Vec<u8>> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(session_key).map_err(|_| CoreError::Invalid)?;
    mac.update(SESSION_BIND);
    mac.update(handshake_hash);
    mac.update(session_public);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Message signed by a session key to prove possession on a new channel.
#[must_use]
pub fn session_proof_message(handshake_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = SESSION_PROOF.to_vec();
    msg.extend_from_slice(handshake_hash);
    msg
}

/// Message signed by both the old and the new key of a session rotation:
/// bound to the channel, the session and the new key.
#[must_use]
pub fn session_rotate_message(handshake_hash: &[u8; 32], session_id: &[u8], new_public: &[u8]) -> Vec<u8> {
    [SESSION_ROTATE, handshake_hash, session_id, new_public].concat()
}

/// Message signed by a session's key to end it, bound to the channel.
#[must_use]
pub fn session_end_message(handshake_hash: &[u8; 32], session_id: &[u8]) -> Vec<u8> {
    [SESSION_END, handshake_hash, session_id].concat()
}

/// Which OPAQUE record of the account a flow uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Record {
    Password,
    /// The recovery words.
    Recovery,
}

/// After a `PowRequired` answer to the first attempt (no proof), solves the
/// challenge into `nonce` and returns true; any other outcome is final.
fn needs_pow<T>(platform: &dyn Platform, result: &Result<T>, nonce: &mut Vec<u8>, challenge: &[u8; 32]) -> Result<bool> {
    match result {
        Err(CoreError::PowRequired(bits)) if nonce.is_empty() && *bits <= pow::MAX_BITS => {
            let expected = 1u64 << *bits;
            platform.pow_progress(0, expected);
            *nonce = pow::solve_reporting(challenge, *bits, &mut |tried| platform.pow_progress(tried, expected))?.to_vec();
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub(super) fn expect(response: &super::rpc::Response, code: u8) -> Result<()> {
    if response.op == code {
        Ok(())
    } else {
        Err(CoreError::Invalid)
    }
}

impl Client {
    pub(crate) async fn guichet(&self) -> Result<Rpc> {
        let rpc = Rpc::open(self.platform.as_ref(), &self.config.guichet_url, Plane::Guichet, &self.keys.guichet).await?;
        self.note_welcome(&rpc.welcome);
        Ok(rpc)
    }

    pub(crate) async fn account_call(rpc: &mut Rpc, req: account_request::Req) -> Result<account_reply::Rep> {
        let body = proto::encode(&proto::AccountRequest { req: Some(req) });
        let response = rpc.call(op::ACCOUNT, &body).await?;
        expect(&response, op::ACCOUNT_REPLY)?;
        let reply: proto::AccountReply = proto::decode(&response.body)?;
        reply.rep.ok_or(CoreError::Invalid)
    }

    async fn register_on(platform: &dyn Platform, rpc: &mut Rpc, login: &str, password: &[u8], invite: &[u8]) -> Result<()> {
        let (request, state) = opaque::client_register_start(password)?;
        let challenge = pow::challenge(pow::Purpose::Register, &rpc.handshake_hash(), &opaque::canonical_login(login));
        let mut nonce = Vec::new();
        let rep = loop {
            let result = Self::account_call(
                rpc,
                account_request::Req::RegisterStart(proto::RegisterStart {
                    login: login.to_owned(),
                    registration_request: request.clone(),
                    pow: nonce.clone(),
                    invite: invite.to_vec(),
                }),
            )
            .await;
            if !needs_pow(platform, &result, &mut nonce, &challenge)? {
                break result?;
            }
        };
        let account_reply::Rep::RegistrationResponse(response) = rep else {
            return Err(CoreError::Invalid);
        };
        Self::finish_registration(rpc, state, password, login, &response).await
    }

    pub(crate) async fn finish_registration(
        rpc: &mut Rpc,
        state: opaque::ClientRegistrationState,
        password: &[u8],
        login: &str,
        response: &[u8],
    ) -> Result<()> {
        let (upload, _export) = opaque::client_register_finish(state, password, login, response)?;
        match Self::account_call(rpc, account_request::Req::RegisterFinish(proto::RegisterFinish { upload })).await? {
            account_reply::Rep::Done(proto::Done { ok: true }) => Ok(()),
            _ => Err(CoreError::Invalid),
        }
    }

    async fn login_on(&mut self, rpc: &mut Rpc, login: &str, password: &[u8]) -> Result<()> {
        self.opaque_login_on(rpc, login, password, Record::Password, true).await
    }

    /// Fresh OPAQUE login that authenticates the channel only (no new
    /// session): the Guichet requires it before changing or deleting the
    /// account.
    pub(crate) async fn reauth_on(&mut self, rpc: &mut Rpc, login: &str, password: &[u8]) -> Result<()> {
        self.opaque_login_on(rpc, login, password, Record::Password, false).await
    }

    /// First half of an OPAQUE login: once it succeeds, the Guichet has
    /// shown that `password` is the one of `record`. It has not seen ours
    /// yet, so nothing changed there.
    pub(crate) async fn opaque_start_on(&self, rpc: &mut Rpc, login: &str, password: &[u8], record: Record) -> Result<opaque::LoginOutcome> {
        let (ke1, state) = opaque::client_login_start(password)?;
        let purpose = match record {
            Record::Password => pow::Purpose::Login,
            Record::Recovery => pow::Purpose::Recovery,
        };
        let challenge = pow::challenge(purpose, &rpc.handshake_hash(), &opaque::canonical_login(login));
        let mut nonce = Vec::new();
        let response = loop {
            let start = proto::LoginStart {
                login: login.to_owned(),
                ke1: ke1.clone(),
                pow: nonce.clone(),
            };
            let result = match record {
                Record::Password => rpc.call(op::OPAQUE_KE1, &proto::encode(&start)).await,
                Record::Recovery => {
                    let body = proto::encode(&proto::RecoveryRequest {
                        req: Some(recovery_request::Req::Start(start)),
                    });
                    rpc.call(op::RECOVERY, &body).await
                }
            };
            if !needs_pow(&*self.platform, &result, &mut nonce, &challenge)? {
                break result?;
            }
        };
        expect(&response, op::OPAQUE_KE2)?;
        let ke2: proto::LoginResponse = proto::decode(&response.body)?;
        opaque::client_login_finish(state, password, login, &ke2.ke2)
    }

    /// OPAQUE login against the password record (`OPAQUE_KE1`/`KE3`) or
    /// the recovery record (`RECOVERY`); with `bind`, a new device-bound
    /// session replaces the stored one.
    pub(crate) async fn opaque_login_on(
        &mut self,
        rpc: &mut Rpc,
        login: &str,
        password: &[u8],
        record: Record,
        bind: bool,
    ) -> Result<()> {
        let outcome = self.opaque_start_on(rpc, login, password, record).await?;
        let session_key = if bind { Some(MlDsa44Key::generate()?) } else { None };
        let public = session_key.as_ref().map(|k| k.public().to_vec()).unwrap_or_default();
        let mac = binding_mac(&outcome.session_key, &rpc.handshake_hash(), &public)?;
        let finish = proto::LoginFinish {
            ke3: outcome.ke3,
            session_public_key: public,
            binding_mac: mac,
        };
        let response = match record {
            Record::Password => rpc.call(op::OPAQUE_KE3, &proto::encode(&finish)).await?,
            Record::Recovery => {
                let body = proto::encode(&proto::RecoveryRequest {
                    req: Some(recovery_request::Req::Finish(finish)),
                });
                rpc.call(op::RECOVERY, &body).await?
            }
        };
        expect(&response, op::SESSION_REPLY)?;
        let reply: proto::SessionReply = proto::decode(&response.body)?;
        if let Some(session_key) = session_key {
            let id: [u8; 16] = reply.session_id.try_into().map_err(|_| CoreError::Invalid)?;
            self.state.session = Some(SessionState {
                id,
                seed: *session_key.seed(),
                expires_ms: reply.expires_at_ms,
            });
            self.state.ext.unshared_session = Some(id);
            // A session this device logged in with is its own.
            self.state.ext.session_not_mine = false;
            self.state.ext.pending_rotation = None;
        }
        let login = opaque::canonical_login(login);
        // The account exists although its sign-up was cut: its name is not lost.
        if let Some((_, name)) = self.signing_up.take().filter(|(of, _)| *of == login) {
            self.state.display_name = name;
        }
        self.state.login = Some(login);
        self.dirty = true;
        Ok(())
    }

    /// New OPAQUE registration under the account, in a channel where a
    /// fresh OPAQUE login ran: the password record (`ChangePassword`). The
    /// recovery record: [`Client::recovery_confirm`].
    pub(crate) async fn reregister_on(rpc: &mut Rpc, login: &str, secret: &[u8]) -> Result<()> {
        let (request, state) = opaque::client_register_start(secret)?;
        let req = account_request::Req::ChangePassword(proto::ChangePassword { registration_request: request });
        let account_reply::Rep::RegistrationResponse(response) = Self::account_call(rpc, req).await? else {
            return Err(CoreError::Invalid);
        };
        Self::finish_registration(rpc, state, secret, login, &response).await
    }

    /// Account state from the Guichet (in an authenticated channel): a
    /// missing recovery record makes the recovery setup mandatory.
    /// Without an answer nothing changes, and a status not known stays so.
    pub(crate) async fn fetch_status_on(&mut self, rpc: &mut Rpc) -> Result<()> {
        // Before the question: what lands after the answer is not in it.
        let over = self.late_requests_over();
        let account_reply::Rep::Status(status) = Self::account_call(rpc, account_request::Req::Status(proto::StatusRequest {})).await? else {
            return Err(CoreError::Invalid);
        };
        self.take_words_status(&status, over)
    }

    /// Creates an account (OPAQUE: the password never leaves the device)
    /// and opens a device-bound session.
    pub async fn register(&mut self, login: &str, password: &str, display_name: &str) -> Result<()> {
        self.register_with_invite(login, password, display_name, &[]).await
    }

    /// [`Client::register`] on a server that registers by invite only.
    pub async fn register_with_invite(&mut self, login: &str, password: &str, display_name: &str, invite: &[u8]) -> Result<()> {
        self.ensure_device()?;
        let mut rpc = self.guichet().await?;
        self.signing_up = Some((opaque::canonical_login(login), display_name.to_owned()));
        // Boxed: the Guichet exchange (OPAQUE, proofs of work, token
        // issuance) is a large future; callers keep a small one.
        let result = Box::pin(async {
            Self::register_on(&*self.platform, &mut rpc, login, password.as_bytes(), invite).await?;
            self.login_on(&mut rpc, login, password.as_bytes()).await?;
            // Nobody has to be asked: an account just made has no words.
            self.pending_recovery = None;
            self.state.ext.words = super::state::WordsBook::default();
            self.set_recovery_status(true, false);
            self.initial_refill_on(&mut rpc).await;
            Box::pin(self.fetch_badges_on(&mut rpc)).await;
            Ok::<(), CoreError>(())
        })
        .await;
        rpc.close().await;
        result
    }

    /// Logs in with OPAQUE and opens a device-bound session.
    pub async fn login(&mut self, login: &str, password: &str) -> Result<()> {
        self.ensure_device()?;
        let same_login = self.state.login.as_deref() == Some(opaque::canonical_login(login).as_str());
        let mut rpc = self.guichet().await?;
        // Boxed: the Guichet exchange (OPAQUE, proofs of work, token
        // issuance) is a large future; callers keep a small one.
        let result = Box::pin(async {
            // A device that still holds a session of this account proves it
            // first: its login attempts are not counted and never need a
            // proof of work (nobody else can lock it out).
            if same_login && self.state.session.is_some() {
                let _ = self.session_on(&mut rpc).await;
            }
            self.login_on(&mut rpc, login, password.as_bytes()).await?;
            if !same_login {
                self.strict_until_asked();
                self.pending_recovery = None;
                self.forget_words(self.backup_enabled());
            }
            self.set_recovery_status(same_login && self.state.ext.recovery_missing, true);
            self.initial_refill_on(&mut rpc).await;
            Box::pin(self.fetch_badges_on(&mut rpc)).await;
            let _ = self.fetch_status_on(&mut rpc).await;
            Ok::<(), CoreError>(())
        })
        .await;
        rpc.close().await;
        result?;
        if self.recovery_unknown() {
            // Once more on a new connection; then the maintenance asks.
            let _ = Box::pin(self.refresh_recovery_status()).await;
        }
        Ok(())
    }

    /// Name carried by the invitations and profiles this device sends from
    /// now on (a device that logged in, rather than registered, has none
    /// until a backup restore or a household transfer gives it one, and
    /// sends no profile meanwhile). Dated like a change of the
    /// profile; nothing leaves for the contacts here.
    pub fn set_display_name(&mut self, display_name: &str) {
        if display_name.is_empty() {
            // No name is no choice for the other devices to follow.
            self.state.display_name.clear();
        } else if let Err(e) = self.dating_profile(|c| c.state.display_name = display_name.to_owned()) {
            self.last_error = Some(format!("name not dated: {e}"));
        }
        self.dirty = true;
    }

    /// Most badges a client keeps (`early` and 16 custom badges).
    pub const MAX_BADGES: usize = 17;

    /// Badges of the account, from the last login (sorted badge ids,
    /// `[a-z0-9_-]{1,32}`).
    #[must_use]
    pub fn badges(&self) -> &[String] {
        &self.state.ext.badges
    }

    /// Lists the badges of the account in an authenticated Guichet
    /// channel. A failure keeps the previous list; what a hostile Guichet
    /// sends is filtered (shape, count, duplicates).
    pub(crate) async fn fetch_badges_on(&mut self, rpc: &mut Rpc) {
        let Ok(account_reply::Rep::Badges(list)) =
            Self::account_call(rpc, account_request::Req::Badges(proto::BadgesRequest {})).await
        else {
            return;
        };
        let mut badges: Vec<String> = list
            .badges
            .into_iter()
            .filter(|b| (1..=32).contains(&b.len()) && b.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-'))
            .take(Self::MAX_BADGES)
            .collect();
        badges.sort();
        badges.dedup();
        if badges != self.state.ext.badges {
            self.state.ext.badges = badges;
            self.dirty = true;
        }
    }

    /// Tokens of every context for today, in the login channel: the
    /// Guichet sees them with the login itself, not later before an
    /// anonymous operation. A failure is counted in
    /// `diagnostics()` and leaves a background refill scheduled: the login
    /// itself succeeded.
    pub(crate) async fn initial_refill_on(&mut self, rpc: &mut Rpc) {
        let today = self.today();
        for context in Context::ALL {
            let held = self.token_count(context);
            if context.per_device_day().is_none() && held >= self.config.low_water(context) {
                continue;
            }
            let count = self.wanted_count(context, today, held);
            if let Err(e) = self.refill_on(rpc, context, today, count).await {
                self.login_refill_failures += 1;
                self.last_error = Some(format!("login token request refused: {e}"));
                self.schedule_refill(context, true);
            }
        }
    }

    /// Proves the device-bound session on a fresh channel.
    pub(super) async fn session_on(&mut self, rpc: &mut Rpc) -> Result<()> {
        let session = self.state.session.clone().ok_or(CoreError::NotLoggedIn)?;
        let key = MlDsa44Key::from_seed(&session.seed);
        let signature = key.sign(&session_proof_message(&rpc.handshake_hash()), b"")?;
        let response = rpc
            .call(
                op::SESSION_PROOF,
                &proto::encode(&proto::SessionProof {
                    session_id: session.id.to_vec(),
                    signature: signature.to_vec(),
                }),
            )
            .await;
        match response {
            Ok(r) => {
                expect(&r, op::SESSION_REPLY)?;
                let reply: proto::SessionReply = proto::decode(&r.body)?;
                if let Some(s) = self.state.session.as_mut() {
                    s.expires_ms = reply.expires_at_ms;
                }
                self.dirty = true;
                Ok(())
            }
            Err(CoreError::Remote(code)) if code == qxp_wire::body::ErrorCode::Unauthorized as u16 => {
                self.state.session = None;
                self.state.ext.pending_rotation = None;
                self.dirty = true;
                Err(CoreError::NotLoggedIn)
            }
            Err(e) => Err(e),
        }
    }

    /// Ends the session at the Guichet; one already gone counts as ended.
    pub(super) async fn end_session_on(&mut self, rpc: &mut Rpc, session: &SessionState) -> Result<()> {
        let key = MlDsa44Key::from_seed(&session.seed);
        let body = proto::SessionEnd {
            session_id: session.id.to_vec(),
            signature: key.sign(&session_end_message(&rpc.handshake_hash(), &session.id), b"")?.to_vec(),
        };
        match rpc.call(op::SESSION_END, &proto::encode(&body)).await {
            Ok(r) => expect(&r, op::SESSION_REPLY),
            Err(CoreError::Remote(code)) if code == qxp_wire::body::ErrorCode::Unauthorized as u16 => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The rotation request of this device's session on the channel `hh`,
    /// and the new key it introduces.
    pub(super) fn session_rotate_request(&mut self, hh: &[u8; 32]) -> Result<(proto::SessionRotate, MlDsa44Key)> {
        let session = self.state.session.clone().ok_or(CoreError::NotLoggedIn)?;
        // A rotation whose answer never came is sent again with the same
        // new key, kept in the persistent state before the call: the
        // Guichet then answers the reply it already gave.
        let kept = self.state.ext.pending_rotation.as_ref().filter(|p| p.old_id == session.id).map(|p| p.new_seed);
        let new = match kept {
            Some(seed) => MlDsa44Key::from_seed(&seed),
            None => {
                let new = MlDsa44Key::generate()?;
                self.state.ext.pending_rotation = Some(super::state::PendingSessionRotation { old_id: session.id, new_seed: *new.seed() });
                self.dirty = true;
                new
            }
        };
        let old = MlDsa44Key::from_seed(&session.seed);
        let message = session_rotate_message(hh, &session.id, &new.public());
        let body = proto::SessionRotate {
            session_id: session.id.to_vec(),
            new_public_key: new.public().to_vec(),
            old_signature: old.sign(&message, b"")?.to_vec(),
            new_signature: new.sign(&message, b"")?.to_vec(),
        };
        Ok((body, new))
    }

    /// Replaces the session's key and id at the Guichet: whoever still
    /// holds the old seed (a removed device) is refused from now on. A
    /// rotation another holder of the old key won first leaves this
    /// device logged out (`NotLoggedIn`): it logs in again with OPAQUE.
    pub(super) async fn rotate_session_on(&mut self, rpc: &mut Rpc) -> Result<()> {
        let (body, new) = self.session_rotate_request(&rpc.handshake_hash())?;
        match rpc.call(op::SESSION_ROTATE, &proto::encode(&body)).await {
            Ok(r) => {
                expect(&r, op::SESSION_REPLY)?;
                let reply: proto::SessionReply = proto::decode(&r.body)?;
                let id: [u8; 16] = reply.session_id.try_into().map_err(|_| CoreError::Invalid)?;
                self.state.session = Some(SessionState { id, seed: *new.seed(), expires_ms: reply.expires_at_ms });
                self.state.ext.unshared_session = None;
                self.state.ext.pending_rotation = None;
                self.session_rotation_failures = 0;
                self.dirty = true;
                Ok(())
            }
            Err(CoreError::Remote(code)) if code == qxp_wire::body::ErrorCode::Unauthorized as u16 => {
                self.state.session = None;
                self.state.ext.pending_rotation = None;
                self.dirty = true;
                Err(CoreError::NotLoggedIn)
            }
            // A network error keeps the pending rotation: the next try
            // replays it instead of rotating to yet another key.
            Err(e) => Err(e),
        }
    }

    /// Brings the verified view of the transparency log up to the latest
    /// head: every entry since the last verified size is
    /// fetched and recomputed against the signed root, so a second key for
    /// a `(context, day)` cannot go unseen. With witnesses configured, only
    /// a head cosigned by enough of them is accepted; a
    /// configuration logged after the latest cosigned head is waited for
    /// (see [`Client::sync_log_until`]) before it counts as not logged.
    pub(crate) async fn sync_log(&mut self) -> Result<()> {
        self.sync_log_until(|_| true).await?;
        self.check_config_logged()
    }

    /// Syncs the log view until `found` holds and the configuration in use
    /// is in it. Witnesses cosign a head some time after it is signed, so
    /// an entry missing from the witnessed view while the log already has
    /// a newer head may only be waiting for its cosignatures: the view is
    /// synced again every [`WITNESS_POLL_MS`] for at most
    /// [`WITNESS_WAIT_MS`]. Returns whether `found` held; nothing is
    /// trusted before it is in a cosigned head.
    pub(crate) async fn sync_log_until(&mut self, found: impl Fn(&Self) -> bool) -> Result<bool> {
        let deadline = self.platform.now_ms().saturating_add(WITNESS_WAIT_MS);
        loop {
            self.sync_view().await?;
            let done = found(self) && self.config_fault() != Some(crate::signedconfig::ConfigFault::NotLogged);
            if done || self.platform.now_ms() >= deadline || !self.cosignature_pending().await? {
                return Ok(done);
            }
            self.witness_waits += 1;
            self.platform.sleep(WITNESS_POLL_MS).await;
        }
    }

    /// True when the log has a head beyond the witnessed view (only with
    /// witnesses required: otherwise the view follows the latest head).
    async fn cosignature_pending(&self) -> Result<bool> {
        if self.keys.witnesses.threshold() == 0 {
            return Ok(false);
        }
        let url = format!("{}/head", self.config.vitrine_url.trim_end_matches('/'));
        let answer: HeadJson =
            serde_json::from_slice(&super::transport::http_get(self.platform.as_ref(), &url).await?).map_err(|_| CoreError::Invalid)?;
        let head = answer.to_head()?;
        head.verify(&self.keys.log)?;
        Ok(head.tree_size > self.state.ext.witnessed_size)
    }

    async fn sync_view(&mut self) -> Result<()> {
        let base = self.config.vitrine_url.trim_end_matches('/').to_owned();
        let threshold = self.keys.witnesses.threshold();
        let url = if threshold > 0 {
            format!("{base}/head?cosigned={threshold}")
        } else {
            format!("{base}/head")
        };
        let answer: HeadJson =
            serde_json::from_slice(&super::transport::http_get(self.platform.as_ref(), &url).await?).map_err(|_| CoreError::Invalid)?;
        let head = answer.to_head()?;
        head.verify(&self.keys.log)?;
        let witnessed_ms = self.keys.witnesses.witness_time(&self.keys.log, &head, &answer.cosignatures)?;
        if self.now().saturating_sub(witnessed_ms) > LOG_FRESH_MS {
            // Every token use comes back here: the alarm once, until a
            // fresh head is accepted.
            self.stale_log_heads += 1;
            if !std::mem::replace(&mut self.log_stale, true) {
                self.alarm(Alarm::TransparencyLogStale);
            }
            return Err(CoreError::UntrustedKey);
        }
        self.log_stale = false;
        let size = self.state.ext.log.size();
        if head.tree_size < size {
            // Only a cosigned head may lag behind what this client already
            // verified (heads seen before witnesses were required, or not
            // yet cosigned): it must then be a prefix of the view.
            if threshold == 0 {
                self.alarm(Alarm::from(LogFault::Rollback));
                return Err(CoreError::UntrustedKey);
            }
            let proof = Box::pin(self.log_consistency(head.tree_size, size)).await?;
            if self.state.ext.log.check_prefix(head.tree_size, &head.root, &proof).is_err() {
                self.alarm(Alarm::from(LogFault::Fork));
                return Err(CoreError::UntrustedKey);
            }
            if head.tree_size > self.state.ext.witnessed_size {
                self.state.ext.witnessed_size = head.tree_size;
                self.dirty = true;
            }
            self.log_synced_ms = self.now();
            return Ok(());
        }
        let mut entries = Vec::new();
        let mut from = size;
        while from < head.tree_size {
            let count = (head.tree_size - from).min(translog::MAX_LIST);
            let page: translog::EntriesJson = serde_json::from_slice(
                &super::transport::http_get(self.platform.as_ref(), &format!("{base}/entries?from={from}&count={count}")).await?,
            )
            .map_err(|_| CoreError::Invalid)?;
            if page.is_empty() || page.len() as u64 > count {
                return Err(CoreError::Network("short log listing"));
            }
            from += page.len() as u64;
            entries.extend(translog::decode_entries(&page)?);
        }
        // A head verified before the view existed (older states) must be
        // contained in the log as now shown.
        let expect = if self.state.ext.log.head.is_none() { self.state.log_head.clone() } else { None };
        let today = self.today();
        let rotated_before = self.state.ext.log.rotated_keys(today);
        if let Err(fault) = self.state.ext.log.apply(&head, &entries, today, expect.as_ref()) {
            self.alarm(Alarm::from(fault));
            return Err(CoreError::UntrustedKey);
        }
        // Every client sees the same rotations, so a rotation timed around
        // one account's refill (to give it a generation of its own) shows
        // on every client, not only to the server.
        if self.state.ext.log.rotated_keys(today) > rotated_before {
            self.alarm(Alarm::TokenKeyRotated);
        }
        self.log_synced_ms = self.now();
        self.state.ext.witnessed_size = head.tree_size;
        self.state.log_head = Some(head);
        self.dirty = true;
        Ok(())
    }

    /// Consistency proof of the log between two sizes.
    pub(crate) async fn log_consistency(&self, from: u64, to: u64) -> Result<ConsistencyJson> {
        let url = format!(
            "{}/consistency?from={from}&to={to}",
            self.config.vitrine_url.trim_end_matches('/')
        );
        serde_json::from_slice(&super::transport::http_get(self.platform.as_ref(), &url).await?).map_err(|_| CoreError::Invalid)
    }

    /// The issuer key of `(context, day)`: the latest generation logged
    /// for it, in a log view synced just before.
    async fn logged_token_key(&mut self, context: Context, day: u32) -> Result<tokens::TokenPublicKey> {
        self.sync_log_until(|c| c.state.ext.log.token_key(context.code(), day, c.state.ext.witnessed_size).is_some())
            .await?;
        self.check_config_logged()?;
        let key = self
            .state
            .ext
            .log
            .token_key(context.code(), day, self.state.ext.witnessed_size)
            .ok_or(CoreError::UntrustedKey)?;
        tokens::public_key_from_spki(&key.spki)
    }

    /// Key id of the token key in use for `(context, day)`, if known.
    pub(crate) fn current_key_id(&self, context: u8, day: u32) -> Option<[u8; 32]> {
        self.state
            .ext
            .log
            .token_key(context, day, self.state.ext.witnessed_size)
            .map(|k| k.key_id)
    }

    /// Drops held tokens issued under a key that is no longer the latest
    /// generation of its `(context, day)` (emergency rotation,
    /// the Poste refuses them). Returns how many were dropped.
    pub(crate) fn drop_stale_tokens(&mut self) -> usize {
        let before = self.state.tokens.len();
        let current: Vec<(u8, u32, Option<[u8; 32]>)> = self
            .state
            .tokens
            .iter()
            .map(|t| (t.context, t.day, self.current_key_id(t.context, t.day)))
            .collect();
        let mut index = 0;
        self.state.tokens.retain(|t| {
            let (_, _, key) = current[index];
            index += 1;
            key.is_none_or(|k| t.token.get(66..98) == Some(&k[..]))
        });
        let dropped = before - self.state.tokens.len();
        if dropped > 0 {
            self.dirty = true;
            self.stale_tokens_dropped += dropped as u64;
        }
        dropped
    }

    /// Syncs the log view when it is older than [`TOKEN_KEY_FRESH_MS`] and
    /// drops the tokens of a generation rotated since. Never relies on the
    /// Poste refusing them: a hostile Poste would keep accepting an old
    /// generation that only a few accounts still hold.
    pub(crate) async fn fresh_token_keys(&mut self) -> Result<()> {
        if self.log_synced_ms != 0 && self.now().saturating_sub(self.log_synced_ms) < TOKEN_KEY_FRESH_MS {
            return Ok(());
        }
        Box::pin(self.sync_log()).await?;
        self.drop_stale_tokens();
        Ok(())
    }

    /// Whether `token` of `context` is under the latest generation of
    /// today's or yesterday's key in the log view (true when the view has
    /// neither, like [`Client::drop_stale_tokens`]).
    pub(crate) fn token_key_current(&self, context: Context, token: &[u8]) -> bool {
        let today = self.today();
        let keys: Vec<[u8; 32]> =
            [today, today.saturating_sub(1)].iter().filter_map(|d| self.current_key_id(context.code(), *d)).collect();
        keys.is_empty() || keys.iter().any(|k| token.get(66..98) == Some(&k[..]))
    }

    /// Withdraws `count` tokens of `context` for `day` (blindly signed:
    /// the Guichet cannot link them to their later use). Opens its own
    /// Guichet connection.
    pub async fn refill_tokens(&mut self, context: Context, day: u32, count: u32) -> Result<usize> {
        let mut rpc = self.guichet().await?;
        // Boxed: the Guichet exchange (OPAQUE, proofs of work, token
        // issuance) is a large future; callers keep a small one.
        let result = Box::pin(async {
            self.session_on(&mut rpc).await?;
            self.refill_on(&mut rpc, context, day, count as usize).await
        })
        .await;
        rpc.close().await;
        result
    }

    /// Refills several `(context, day)` in one Guichet connection (the
    /// Guichet sees one refill event, not one per context), each up to
    /// [`ClientConfig::refill_count`] for the tokens held for that day.
    pub(crate) async fn refill_many(&mut self, wanted: &[(Context, u32)]) -> Result<usize> {
        let mut rpc = self.guichet().await?;
        let result = async {
            self.session_on(&mut rpc).await?;
            let mut got = 0;
            for (context, day) in wanted {
                let count = self.wanted_count(*context, *day, self.held_for(*context, *day));
                got += self.refill_on(&mut rpc, *context, *day, count).await?;
            }
            Ok(got)
        }
        .await;
        rpc.close().await;
        result
    }

    /// Tokens to ask for: by need, or the fixed number of a rare action,
    /// once for each day.
    fn wanted_count(&self, context: Context, day: u32, held: usize) -> usize {
        if context.per_device_day().is_some() && self.fixed_asked(context) >= day {
            return 0;
        }
        self.config.refill_count(context, held)
    }

    /// Last day the fixed request of `context` was made for (0: none).
    pub(crate) fn fixed_asked(&self, context: Context) -> u32 {
        self.state.ext.fixed_asked.iter().find(|(c, _)| *c == context.code()).map_or(0, |(_, day)| *day)
    }

    /// Whether today's fixed request of `context` was never made: the
    /// device was off when it was due. Its use of the tokens plays no part.
    pub(crate) fn fixed_missed(&self, context: Context) -> bool {
        context.per_device_day().is_some() && self.fixed_asked(context) < self.today()
    }

    /// Tokens of `context` that will still be valid on `day`.
    fn held_for(&self, context: Context, day: u32) -> usize {
        self.state
            .tokens
            .iter()
            .filter(|t| t.context == context.code() && (t.day == day || t.day + 1 == day))
            .count()
    }

    /// Token requests on an authenticated Guichet channel, in requests of
    /// at most one batch.
    async fn refill_on(&mut self, rpc: &mut Rpc, context: Context, day: u32, count: usize) -> Result<usize> {
        let capped = context.per_device_day().is_some();
        let result = match self.refill_on_inner(rpc, context, day, count).await {
            // Other devices of the account took the day's tokens: nothing
            // to do, and no reason to hold back the refills of the other
            // contexts.
            Err(CoreError::Remote(code)) if capped && code == qxp_wire::body::ErrorCode::Quota as u16 => Ok(0),
            other => other,
        };
        if capped && result.is_ok() && count > 0 && self.fixed_asked(context) < day {
            let asked = &mut self.state.ext.fixed_asked;
            asked.retain(|(c, _)| *c != context.code());
            asked.push((context.code(), day));
            self.dirty = true;
        }
        result
    }

    async fn refill_on_inner(&mut self, rpc: &mut Rpc, context: Context, day: u32, count: usize) -> Result<usize> {
        let held = self
            .state
            .tokens
            .iter()
            .filter(|t| t.context == context.code() && t.day == day)
            .count();
        let mut left = count.min(MAX_TOKENS_PER_DAY.saturating_sub(held));
        if left == 0 {
            return Ok(0);
        }
        let public = self.logged_token_key(context, day).await?;
        let key_id = tokens::token_key_id(&public)?;
        let challenge = Challenge::new(&self.config.issuer, &self.config.origin, context, day)?;
        let batch = self.config.batch();
        let mut got = 0;
        while left > 0 {
            let n = left.min(batch);
            left -= n;
            let mut pending = Vec::with_capacity(n);
            let mut requests = Vec::with_capacity(n);
            for _ in 0..n {
                let (req, state) = tokens::request(&public, &challenge)?;
                requests.push(req.to_vec());
                pending.push(state);
            }
            // Beyond the free daily quota the Guichet asks a proof of work
            // bound to these requests: solved once, then
            // sent again.
            let mut nonce = Vec::new();
            let response = loop {
                let result = rpc
                    .call(
                        op::TOKENS_REQ,
                        &proto::encode(&proto::TokensRequest {
                            context: u32::from(context.code()),
                            day,
                            requests: requests.clone(),
                            pow: nonce.clone(),
                        }),
                    )
                    .await;
                let challenge = pow::tokens_challenge(&rpc.handshake_hash(), u32::from(context.code()), day, &requests);
                if !needs_pow(&*self.platform, &result, &mut nonce, &challenge)? {
                    break result?;
                }
            };
            expect(&response, op::TOKENS)?;
            let tokens_rep: proto::TokensResponse = proto::decode(&response.body)?;
            if tokens_rep.responses.len() > pending.len() {
                return Err(CoreError::Invalid);
            }
            for (state, resp) in pending.iter().zip(&tokens_rep.responses) {
                let token = tokens::finalize(&public, state, resp)?;
                let parsed = tokens::parse(&token)?;
                tokens::verify(&public, &key_id, &challenge.digest(), &parsed)?;
                self.state.tokens.push(StoredToken {
                    context: context.code(),
                    day,
                    token: token.to_vec(),
                });
                got += 1;
            }
            self.dirty = true;
        }
        Ok(got)
    }

    /// Takes one token valid now (today's or yesterday's, the oldest
    /// first). Never contacts the Guichet: an empty wallet
    /// schedules a background refill and the operation waits for it.
    pub async fn take_token(&mut self, context: Context) -> Result<Vec<u8>> {
        self.fresh_token_keys().await?;
        Ok(self.take_token_entry_now(context)?.token)
    }

    /// Same as [`Client::take_token`], keeping the day of the token so it can
    /// be returned unused. For deposits that can wait without a token: when
    /// the log cannot be read now (network cut), no token is known to be
    /// under a current key, which is `NoToken`. The deposit takes one when it
    /// leaves.
    pub(crate) async fn take_token_entry(&mut self, context: Context) -> Result<StoredToken> {
        match self.fresh_token_keys().await {
            Err(e) if super::messaging::is_transient(&e) => return Err(CoreError::NoToken),
            other => other?,
        }
        self.take_token_entry_now(context)
    }

    /// The same without a look at the log, so without the network.
    pub(crate) fn take_token_entry_now(&mut self, context: Context) -> Result<StoredToken> {
        let today = self.today();
        self.state
            .tokens
            .retain(|t| t.day + 1 >= today && t.day <= today + 1);
        let current = [today, today.saturating_sub(1)].map(|d| (d, self.current_key_id(context.code(), d)));
        let found = self
            .state
            .tokens
            .iter()
            .enumerate()
            .filter(|(_, t)| t.context == context.code() && (t.day == today || t.day + 1 == today))
            // Not under a key rotated since.
            .filter(|(_, t)| {
                current
                    .iter()
                    .find(|(d, _)| *d == t.day)
                    .and_then(|(_, k)| *k)
                    .is_none_or(|k| t.token.get(66..98) == Some(&k[..]))
            })
            .min_by_key(|(_, t)| t.day)
            .map(|(i, _)| i);
        let Some(pos) = found else {
            if context.per_device_day().is_none() {
                self.schedule_refill(context, true);
            }
            return Err(CoreError::NoToken);
        };
        self.dirty = true;
        let token = self.state.tokens.remove(pos);
        if self.token_count(context) < self.config.low_water(context) {
            self.schedule_refill(context, false);
        }
        Ok(token)
    }

    /// Tokens currently held for `context`.
    #[must_use]
    pub fn token_count(&self, context: Context) -> usize {
        let today = day_of(self.now());
        self.state
            .tokens
            .iter()
            .filter(|t| t.context == context.code() && (t.day == today || t.day + 1 == today))
            .count()
    }
}

//! Request plane of the Guichet, inside Noise hybridNK. The connection is
//! short-lived: a few operations, then closed.

use std::sync::Arc;

use qxp_core::client::account::{binding_mac, session_end_message, session_proof_message, session_rotate_message};
use qxp_core::kdf::ct_eq;
use qxp_core::opaque::{canonical_login, ServerKeys, ServerLoginState};
use qxp_core::proto::{self, account_reply, account_request, recovery_request};
use qxp_core::recovery;
use qxp_core::sig::MlDsa44Public;
use qxp_core::tokens::{Context, TOKEN_REQUEST_LEN};
use qxp_wire::body::ErrorCode;
use qxp_wire::{op, Plane};
use sqlx::Row;

use super::batch::NewSession;
use super::registration::RegistrationMode;
use super::{current_hour, Guichet, SESSION_REPLAY_HOURS, EXTRA_TOKENS_POW_BITS, MAX_BADGE_REQUESTS};
use qxp_core::badge;
use qxp_core::pow;
use crate::limits::{ConnBudget, ConnLimits};
use crate::ws::{accept_noise, error_message, reply, Conn, NextRequest};
use crate::{now_ms, today};

pub const LIMITS: ConnLimits = ConnLimits {
    // A login channel carries OPAQUE (4 with proofs of work), a session
    // proof, the first fill of every token context (8 deposit + 3 x 2
    // requests of 32 for the shipped reserve) and two account reads: 23.
    // A background refill of today and tomorrow from empty: 29.
    max_ops: 32,
    idle_ms: 30_000,
    lifetime_ms: 5 * 60_000,
    ops_per_second: 10,
};
/// Longest time from the answer to `RecoverySetup` to the end of the write
/// of its `RegisterFinish`: the wait for the request, for a database
/// connection, then the two exchanges of one statement (prepare, execute).
#[must_use]
pub fn latest_write_ms(statement_timeout_ms: u64) -> u64 {
    let acquire = u64::try_from(crate::db::ACQUIRE_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    LIMITS.idle_ms.saturating_add(acquire).saturating_add(statement_timeout_ms.saturating_mul(2))
}
/// Time a slow client (WebAssembly on a phone) may need per Argon2id
/// evaluation of the proof of work: the channel waits for a solution this
/// long per expected evaluation (2^bits), so an honest client solving the
/// difficulty it was given is never cut off by the idle timeout.
const POW_EVAL_BUDGET_MS: u64 = 10;
/// Longest wait for one solution.
const POW_WAIT_MAX_MS: u64 = 30 * 60_000;

/// Wait granted to solve a proof of work of `bits`.
#[must_use]
pub fn pow_wait_ms(bits: u8) -> u64 {
    (1u64 << bits.min(pow::MAX_BITS)).saturating_mul(POW_EVAL_BUDGET_MS).min(POW_WAIT_MAX_MS)
}

/// Most tokens per request.
pub const MAX_TOKENS_PER_REQUEST: usize = 32;
/// Login length bounds (characters, after canonicalization).
pub const LOGIN_MIN: usize = 2;
pub const LOGIN_MAX: usize = 64;

/// What a registration in progress on this connection will write.
enum Purpose {
    /// A new account.
    NewAccount,
    /// A new password record of the authenticated account.
    Password,
    /// The recovery record of the authenticated account, in place of
    /// the one of version `replaces` (0: the account has none).
    Recovery { replaces: u32 },
}

/// What the rights of a channel over an account rest on. Checked again in
/// the database before each use: they end, here and on every other
/// channel, when the password changes or the session is revoked. Kept in
/// the memory of the connection only.
#[derive(Clone, Copy)]
enum Right {
    /// OPAQUE ran on this channel while the account's password record had
    /// this SHA-256.
    Password([u8; 32]),
    /// The key of this device session signed on this channel.
    Session([u8; 16]),
}

/// Registration in progress on this connection.
struct Registration {
    /// Canonical login.
    login: String,
    purpose: Purpose,
}

/// Which OPAQUE record a login runs against.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Record {
    Password,
    /// The recovery words (`RECOVERY`, kind 1 of `opaque_records`).
    Recovery,
}

/// OPAQUE login in progress.
struct PendingLogin {
    state: ServerLoginState,
    login: String,
    account: Option<i64>,
    /// SHA-256 of the record the login runs against.
    against: [u8; 32],
    /// Counted as a failure until KE3 succeeds.
    counted: bool,
    record: Record,
}

#[derive(Default)]
struct ConnState {
    registration: Option<Registration>,
    login: Option<PendingLogin>,
    /// Authenticated account: use [`authorized`] or [`fresh`].
    account: Option<(i64, Right)>,
    /// Canonical login proven by OPAQUE on this channel.
    fresh_login: Option<String>,
    /// Session created on this channel (kept by a password change).
    own_session: Option<[u8; 16]>,
    /// One proof of work is verified per channel at most: every other
    /// attempt needs a new Noise handshake (cost bound of verification).
    pow_checked: bool,
    /// Difficulty announced on this channel: the solution is checked
    /// against it even when the hour's difficulty grew meanwhile (a
    /// client is never asked twice on one channel for one purpose and
    /// login, and an easy answer opens nothing else).
    pow_asked: Option<(pow::Purpose, String, u8)>,
    /// Login of the account written on this channel: its password was
    /// just proven here, so logging in to it is not
    /// an attempt to count.
    written: Option<String>,
    /// Token proofs of work: each costs an evaluation, so a channel gets
    /// one wrong solution and checks a request's challenge once (at most
    /// `max_ops` entries).
    token_pow_failed: bool,
    token_pow_spent: Vec<[u8; 32]>,
}

type Answer = Result<(u8, Vec<u8>), (ErrorCode, u32)>;

fn err(code: ErrorCode) -> (ErrorCode, u32) {
    (code, 0)
}

fn db(_: sqlx::Error) -> (ErrorCode, u32) {
    err(ErrorCode::Unavailable)
}

/// Canonical login, or `None` when it is not acceptable.
#[must_use]
pub fn valid_login(login: &str) -> Option<String> {
    let canonical = canonical_login(login);
    let count = canonical.chars().count();
    let ok = (LOGIN_MIN..=LOGIN_MAX).contains(&count)
        && canonical.chars().all(|c| !c.is_control() && !c.is_whitespace());
    ok.then_some(canonical)
}

pub async fn serve(guichet: Arc<Guichet>, conn: Conn) {
    let welcome = guichet.welcome();
    let Some(mut noise) = accept_noise(conn, Plane::Guichet, &guichet.keys.noise, &welcome).await else {
        return;
    };
    let handshake_hash = noise.handshake_hash();
    let mut budget = ConnBudget::new(LIMITS);
    let mut state = ConnState::default();
    loop {
        // While a proof of work is being solved, the channel waits for it.
        let extra = state.pow_asked.as_ref().map_or(0, |(_, _, bits)| pow_wait_ms(*bits));
        let pow_wait = if state.pow_checked { 0 } else { extra };
        let deadline = budget.next_deadline(LIMITS.idle_ms.max(pow_wait), extra);
        let NextRequest::Records(requests) = noise.next(Plane::Guichet, deadline).await else {
            break;
        };
        if !budget.charge(requests.len(), extra) {
            break;
        }
        for request in requests {
            let answer = match handle(&guichet, &mut state, &handshake_hash, request.op, &request.body).await {
                Ok((code, body)) => {
                    reply(code, request.rid, &body).unwrap_or_else(|| error_message(request.rid, ErrorCode::Invalid, 0))
                }
                Err((code, retry)) => error_message(request.rid, code, retry),
            };
            if !noise.send(&answer).await {
                return;
            }
        }
    }
    noise.conn.close().await;
}

/// Checks the proof of work of `purpose` on this channel: `Ok` when none
/// is needed or it is valid; otherwise `PowRequired` with the difficulty in
/// the retry field.
async fn check_pow(st: &mut ConnState, hh: &[u8; 32], purpose: pow::Purpose, login: &str, bits: u8, nonce: &[u8]) -> Result<(), (ErrorCode, u32)> {
    let asked = st.pow_asked.as_ref().filter(|(p, l, _)| *p == purpose && l == login).map(|(_, _, bits)| *bits);
    let bits = asked.map_or(bits, |asked| asked.min(bits));
    if bits == 0 {
        return Ok(());
    }
    if nonce.is_empty() || st.pow_checked {
        st.pow_asked = Some((purpose, login.to_owned(), bits));
        return Err((ErrorCode::PowRequired, u32::from(bits)));
    }
    st.pow_checked = true;
    let challenge = pow::challenge(purpose, hh, login);
    let nonce = nonce.to_vec();
    match crate::offload_or_shed(move || pow::verify(&challenge, bits, &nonce)).await {
        Ok(Some(true)) => Ok(()),
        Ok(_) => Err((ErrorCode::PowRequired, u32::from(bits))),
        // Not checked: the client may send the same proof again.
        Err(crate::Shed) => {
            st.pow_checked = false;
            Err((ErrorCode::Unavailable, 1_000))
        }
    }
}

/// The account this channel acts for, if what it proved still holds.
async fn authorized(g: &Guichet, st: &mut ConnState) -> Result<i64, (ErrorCode, u32)> {
    let (account, right) = st.account.ok_or(err(ErrorCode::Unauthorized))?;
    let holds = match right {
        Right::Password(against) => sqlx::query("SELECT 1 FROM accounts WHERE id = $1 AND sha256(registration) = $2")
            .bind(account)
            .bind(&against[..])
            .fetch_optional(&g.pool)
            .await
            .map_err(db)?
            .is_some(),
        // A household rotates the session its devices share: one that is a
        // rotation behind still holds it.
        Right::Session(id) => {
            g.writes.session(&id).is_some()
                || sqlx::query("SELECT 1 FROM sessions WHERE account_id = $1 AND (id = $2 OR previous_id = $2)")
                    .bind(account)
                    .bind(&id[..])
                    .fetch_optional(&g.pool)
                    .await
                    .map_err(db)?
                    .is_some()
        }
    };
    if holds {
        Ok(account)
    } else {
        Err(revoked(st))
    }
}

/// Ends the rights of the channel.
fn revoked(st: &mut ConnState) -> (ErrorCode, u32) {
    st.account = None;
    st.fresh_login = None;
    st.own_session = None;
    err(ErrorCode::Unauthorized)
}

/// Whether this channel proved a device session of the account `login`
/// (its attempts are neither counted nor charged).
async fn session_of(g: &Guichet, st: &mut ConnState, login: &str) -> Result<bool, (ErrorCode, u32)> {
    let account = match authorized(g, st).await {
        Ok(account) => account,
        Err((ErrorCode::Unauthorized, _)) => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(sqlx::query("SELECT 1 FROM accounts WHERE id = $1 AND login_key = $2")
        .bind(account)
        .bind(&g.login_key(login)[..])
        .fetch_optional(&g.pool)
        .await
        .map_err(db)?
        .is_some())
}

async fn handle(g: &Guichet, st: &mut ConnState, hh: &[u8; 32], code: u8, body: &[u8]) -> Answer {
    match code {
        op::ACCOUNT => {
            let request: proto::AccountRequest = proto::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
            let rep = account(g, st, hh, request.req.ok_or(err(ErrorCode::Invalid))?).await?;
            Ok((
                op::ACCOUNT_REPLY,
                proto::encode(&proto::AccountReply { rep: Some(rep) }),
            ))
        }
        op::OPAQUE_KE1 => {
            let start: proto::LoginStart = proto::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
            login_start(g, st, hh, start, Record::Password).await
        }
        op::OPAQUE_KE3 => {
            let finish: proto::LoginFinish = proto::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
            login_finish(g, st, hh, finish, Record::Password).await
        }
        op::RECOVERY => {
            let request: proto::RecoveryRequest = proto::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
            match request.req.ok_or(err(ErrorCode::Invalid))? {
                recovery_request::Req::Start(start) => login_start(g, st, hh, start, Record::Recovery).await,
                recovery_request::Req::Finish(finish) => login_finish(g, st, hh, finish, Record::Recovery).await,
            }
        }
        op::SESSION_PROOF => session_proof(g, st, hh, body).await,
        op::SESSION_ROTATE => session_rotate(g, st, hh, body).await,
        op::SESSION_END => session_end(g, st, hh, body).await,
        op::TOKENS_REQ => issue_tokens(g, st, hh, body).await,
        op::BADGE_ISSUE => issue_badge(g, st, body).await,
        op::PING => Ok((op::PONG, body.to_vec())),
        _ => Err(err(ErrorCode::Unsupported)),
    }
}

async fn login_free(g: &Guichet, login: &str) -> Result<bool, (ErrorCode, u32)> {
    let taken = sqlx::query("SELECT 1 FROM accounts WHERE login_key = $1")
        .bind(&g.login_key(login)[..])
        .fetch_optional(&g.pool)
        .await
        .map_err(db)?
        .is_some();
    Ok(!taken)
}

async fn account(
    g: &Guichet,
    st: &mut ConnState,
    hh: &[u8; 32],
    req: account_request::Req,
) -> Result<account_reply::Rep, (ErrorCode, u32)> {
    match req {
        account_request::Req::RegisterStart(r) => {
            let login = valid_login(&r.login).ok_or(err(ErrorCode::Invalid))?;
            let mode = g.registration_mode();
            if mode == RegistrationMode::Closed {
                return Err(err(ErrorCode::Unsupported));
            }
            // The global budget is charged only when the account is
            // written (starts never finished must not use it up); a spent
            // one is refused before any proof of work.
            let registrations = g.registrations().await.map_err(db)?;
            if g.registrations_spent(registrations) {
                return Err((ErrorCode::Quota, 600_000));
            }
            check_pow(st, hh, pow::Purpose::Register, &login, g.registration_pow_bits(registrations), &r.pow).await?;
            if !login_free(g, &login).await? {
                return Err(err(ErrorCode::Conflict));
            }
            // Spent here, after the proof of work and before the account
            // exists: the account's transaction never touches invites.
            if mode == RegistrationMode::Invite {
                g.spend_invite(&r.invite).await.map_err(err)?;
            }
            let response = g
                .keys
                .opaque
                .register_start(&r.registration_request, login.as_bytes())
                .map_err(|_| err(ErrorCode::Invalid))?;
            st.registration = Some(Registration {
                login,
                purpose: Purpose::NewAccount,
            });
            Ok(account_reply::Rep::RegistrationResponse(response))
        }
        account_request::Req::RegisterFinish(f) => {
            let registration = st.registration.take().ok_or(err(ErrorCode::Invalid))?;
            let file = ServerKeys::register_finish(&f.upload).map_err(|_| err(ErrorCode::Invalid))?;
            let day = i32::try_from(today()).map_err(|_| err(ErrorCode::Unavailable))?;
            match registration.purpose {
                Purpose::NewAccount => {
                    new_account(g, &registration.login, &file, day).await?;
                    st.written = Some(registration.login);
                }
                Purpose::Password => {
                    // The old password stops working now, on the channels
                    // it opened too; every other session of the account is
                    // revoked (only the one opened on this channel stays),
                    // at once: a revocation must survive a crash.
                    let (account, against) = password_right(st)?;
                    let _writing = g.writes.hold().await;
                    let mut tx = g.pool.begin().await.map_err(db)?;
                    let changed = sqlx::query("UPDATE accounts SET registration = $1 WHERE id = $2 AND sha256(registration) = $3")
                        .bind(&file)
                        .bind(account)
                        .bind(&against[..])
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                    if changed.rows_affected() != 1 {
                        return Err(revoked(st));
                    }
                    g.writes.revoke(account, st.own_session);
                    sqlx::query("DELETE FROM sessions WHERE account_id = $1 AND id <> $2")
                        .bind(account)
                        .bind(st.own_session.map(|s| s.to_vec()).unwrap_or_default())
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                    tx.commit().await.map_err(db)?;
                    st.account = Some((account, Right::Password(qxp_core::kdf::sha256(&[&file]))));
                }
                Purpose::Recovery { replaces } => {
                    let (account, against) = password_right(st)?;
                    // One statement: the account row is locked, so that no
                    // password change falls between, and the words the user
                    // meant are compared as they are replaced (of two changes
                    // the later fails). One, because a late request must be
                    // over in `latest_write_ms`.
                    let written = if replaces == 0 {
                        sqlx::query(
                            "INSERT INTO opaque_records (account_id, kind, registration, created_day)
                             SELECT id, 1, $2, $3 FROM accounts WHERE id = $1 AND sha256(registration) = $4 FOR UPDATE
                             ON CONFLICT DO NOTHING",
                        )
                    } else {
                        sqlx::query(
                            "UPDATE opaque_records SET registration = $2, created_day = $3, version = version + 1
                             WHERE account_id = (SELECT id FROM accounts WHERE id = $1 AND sha256(registration) = $4 FOR UPDATE)
                             AND kind = 1 AND version = $5",
                        )
                    };
                    let written = written.bind(account).bind(&file).bind(day).bind(&against[..]);
                    let written = if replaces == 0 { written } else { written.bind(i64::from(replaces)) };
                    if written.execute(&g.pool).await.map_err(db)?.rows_affected() == 0 {
                        // Another password by now, or other words.
                        authorized(g, st).await?;
                        return Err(err(ErrorCode::Conflict));
                    }
                }
            }
            Ok(account_reply::Rep::Done(proto::Done { ok: true }))
        }
        account_request::Req::ChangePassword(c) => {
            let login = fresh(g, st).await?;
            let response = g
                .keys
                .opaque
                .register_start(&c.registration_request, login.as_bytes())
                .map_err(|_| err(ErrorCode::Invalid))?;
            st.registration = Some(Registration {
                login,
                purpose: Purpose::Password,
            });
            Ok(account_reply::Rep::RegistrationResponse(response))
        }
        account_request::Req::RecoverySetup(r) => {
            let login = fresh(g, st).await?;
            let response = g
                .keys
                .opaque
                .register_start(&r.registration_request, &recovery::credential_id(&login))
                .map_err(|_| err(ErrorCode::Invalid))?;
            st.registration = Some(Registration {
                login,
                purpose: Purpose::Recovery { replaces: r.replaces },
            });
            Ok(account_reply::Rep::RegistrationResponse(response))
        }
        account_request::Req::Status(_) => {
            let account = authorized(g, st).await?;
            let words = sqlx::query("SELECT version, registration FROM opaque_records WHERE account_id = $1 AND kind = 1")
                .bind(account)
                .fetch_optional(&g.pool)
                .await
                .map_err(db)?;
            let Some(words) = words else {
                return Ok(account_reply::Rep::Status(proto::AccountStatus::default()));
            };
            let version: i32 = words.try_get("version").map_err(db)?;
            let record: Vec<u8> = words.try_get("registration").map_err(db)?;
            Ok(account_reply::Rep::Status(proto::AccountStatus {
                recovery: true,
                words_version: u32::try_from(version).map_err(|_| err(ErrorCode::Unavailable))?,
                words_id: recovery::words_id(&record).to_vec(),
            }))
        }
        account_request::Req::Badges(_) => {
            // Any authenticated channel (OPAQUE or device session).
            let account = authorized(g, st).await?;
            let rows = sqlx::query("SELECT badge FROM account_badges WHERE account_id = $1 ORDER BY badge LIMIT 17")
                .bind(account)
                .fetch_all(&g.pool)
                .await
                .map_err(db)?;
            let badges = rows.iter().map(|r| r.try_get("badge")).collect::<Result<Vec<String>, _>>().map_err(db)?;
            Ok(account_reply::Rep::Badges(proto::BadgeList { badges }))
        }
        account_request::Req::Delete(_) => {
            // Requires a fresh OPAQUE login on this channel.
            let (account, against) = password_right(st)?;
            let _writing = g.writes.hold().await;
            let deleted = sqlx::query("DELETE FROM accounts WHERE id = $1 AND sha256(registration) = $2")
                .bind(account)
                .bind(&against[..])
                .execute(&g.pool)
                .await
                .map_err(db)?;
            let refused = revoked(st);
            if deleted.rows_affected() != 1 {
                return Err(refused);
            }
            g.writes.forget(account);
            Ok(account_reply::Rep::Done(proto::Done { ok: true }))
        }
    }
}

/// The account proven by OPAQUE on this channel, and the SHA-256 of the
/// password record it had then: the operations that change the account need
/// it, and write only while the account has that record.
fn password_right(st: &ConnState) -> Result<(i64, [u8; 32]), (ErrorCode, u32)> {
    match st.account {
        Some((account, Right::Password(against))) => Ok((account, against)),
        _ => Err(err(ErrorCode::Unauthorized)),
    }
}

/// The canonical login proven by OPAQUE on this channel, if the password
/// did not change since.
async fn fresh(g: &Guichet, st: &mut ConnState) -> Result<String, (ErrorCode, u32)> {
    password_right(st)?;
    authorized(g, st).await?;
    st.fresh_login.clone().ok_or(err(ErrorCode::Unauthorized))
}

/// Inserts a new account and charges the registration budget in one
/// transaction.
async fn new_account(g: &Guichet, login: &str, file: &[u8], day: i32) -> Result<(), (ErrorCode, u32)> {
    let key = g.login_key(login);
    let mut tx = g.pool.begin().await.map_err(db)?;
    let inserted = sqlx::query(
        "INSERT INTO accounts (login_key, registration, created_day, last_login_week) VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(&key[..])
    .bind(file)
    .bind(day)
    .bind(g.week_of_use())
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    if inserted.is_none() {
        return Err(err(ErrorCode::Conflict));
    }
    if !g.charge_registration(&mut tx).await.map_err(db)? {
        return Err((ErrorCode::Quota, 600_000));
    }
    tx.commit().await.map_err(db)?;
    Ok(())
}

async fn login_start(g: &Guichet, st: &mut ConnState, hh: &[u8; 32], start: proto::LoginStart, record: Record) -> Answer {
    let login = valid_login(&start.login).ok_or(err(ErrorCode::Invalid))?;
    // A channel that proved a device session of this account, or wrote
    // the account, is exempt: nobody else can lock its owner out.
    let counted = st.written.as_deref() != Some(login.as_str()) && !session_of(g, st, &login).await?;
    if counted {
        // No hard lock: after a few failures in the hour, each attempt (by
        // anyone) needs a proof of work that grows with the failures. The
        // recovery words share the counter of the password.
        let purpose = match record {
            Record::Password => pow::Purpose::Login,
            Record::Recovery => pow::Purpose::Recovery,
        };
        let bits = Guichet::login_pow_bits(g.failures(&login));
        check_pow(st, hh, purpose, &login, bits, &start.pow).await?;
        // With OPAQUE a wrong password fails on the client, which then never
        // sends KE3: every KE1 counts as an attempt, a success is forgiven.
        g.record_failure(&login);
    }
    let key = g.login_key(&login);
    let row = match record {
        Record::Password => sqlx::query("SELECT id, registration FROM accounts WHERE login_key = $1")
            .bind(&key[..])
            .fetch_optional(&g.pool)
            .await
            .map_err(db)?,
        Record::Recovery => sqlx::query(
            "SELECT a.id, r.registration FROM accounts a JOIN opaque_records r ON r.account_id = a.id AND r.kind = 1
             WHERE a.login_key = $1",
        )
        .bind(&key[..])
        .fetch_optional(&g.pool)
        .await
        .map_err(db)?,
    };
    let (account, file) = match row {
        Some(r) => (
            Some(r.try_get::<i64, _>("id").map_err(db)?),
            Some(r.try_get::<Vec<u8>, _>("registration").map_err(db)?),
        ),
        None => (None, None),
    };
    let credential = match record {
        Record::Password => login.as_bytes().to_vec(),
        Record::Recovery => recovery::credential_id(&login),
    };
    // Unknown login (or no recovery record): OPAQUE answers with a fake
    // record (no enumeration).
    let (ke2, server_state) = g
        .keys
        .opaque
        .login_start(file.as_deref(), &start.ke1, &credential, &login)
        .map_err(|_| err(ErrorCode::Invalid))?;
    st.login = Some(PendingLogin {
        state: server_state,
        login,
        account,
        against: qxp_core::kdf::sha256(&[file.as_deref().unwrap_or_default()]),
        counted,
        record,
    });
    Ok((op::OPAQUE_KE2, proto::encode(&proto::LoginResponse { ke2 })))
}

/// Session expiry, rounded up to the hour (no creation time
/// to the millisecond in the database; stored as an hour number).
fn session_expiry(session_ms: u64) -> u64 {
    (now_ms() + session_ms).div_ceil(3_600_000) * 3_600_000
}

fn hour_of(ms: u64) -> Result<i64, (ErrorCode, u32)> {
    i64::try_from(ms / 3_600_000).map_err(|_| err(ErrorCode::Unavailable))
}

/// A new session, kept in memory until the next batch write.
fn create_session(g: &Guichet, account: i64, public_key: &[u8]) -> Result<([u8; 16], u64), (ErrorCode, u32)> {
    let id = qxp_core::kdf::random::<16>().map_err(|_| err(ErrorCode::Unavailable))?;
    let expires = session_expiry(g.session_ms);
    let session = NewSession {
        account,
        public_key: public_key.to_vec(),
        expires_hour: hour_of(expires)?,
    };
    if !g.writes.add_session(id, session) {
        return Err((ErrorCode::Unavailable, 1_000));
    }
    Ok((id, expires))
}

async fn login_finish(g: &Guichet, st: &mut ConnState, hh: &[u8; 32], finish: proto::LoginFinish, record: Record) -> Answer {
    let pending = st.login.take().ok_or(err(ErrorCode::Invalid))?;
    if pending.record != record {
        return Err(err(ErrorCode::Invalid));
    }
    let Ok(session_key) = pending.state.finish(&finish.ke3) else {
        return Err(err(ErrorCode::Unauthorized));
    };
    let Some(account) = pending.account else {
        // Cannot happen: OPAQUE fails for a fake record.
        return Err(err(ErrorCode::Unauthorized));
    };
    // The session key (or, without one, the channel) is bound to this
    // channel and to the OPAQUE login.
    let expected = binding_mac(&session_key, hh, &finish.session_public_key).map_err(|_| err(ErrorCode::Invalid))?;
    let new_session = !finish.session_public_key.is_empty();
    if !ct_eq(&expected, &finish.binding_mac)
        || (new_session && MlDsa44Public::from_bytes(&finish.session_public_key).is_err())
    {
        return Err(err(ErrorCode::Unauthorized));
    }
    // Password changes write under it too: this login is either over before
    // one, and revoked by it, or finds the record changed.
    let writing = g.writes.hold().await;
    let row = sqlx::query(
        "SELECT sha256(a.registration) AS password, sha256(r.registration) AS recovery FROM accounts a
         LEFT JOIN opaque_records r ON r.account_id = a.id AND r.kind = 1 WHERE a.id = $1",
    )
    .bind(account)
    .fetch_optional(&g.pool)
    .await
    .map_err(db)?
    .ok_or(err(ErrorCode::Unauthorized))?;
    let password: Vec<u8> = row.try_get("password").map_err(db)?;
    let against: Option<Vec<u8>> = match record {
        Record::Password => Some(password.clone()),
        Record::Recovery => row.try_get("recovery").map_err(db)?,
    };
    if against.as_deref() != Some(&pending.against[..]) {
        return Err(err(ErrorCode::Unauthorized));
    }
    let password: [u8; 32] = password.try_into().map_err(|_| err(ErrorCode::Unavailable))?;
    if record == Record::Recovery {
        // Recovery revokes every session of the account, at once.
        g.writes.revoke(account, None);
        sqlx::query("DELETE FROM sessions WHERE account_id = $1")
            .bind(account)
            .execute(&g.pool)
            .await
            .map_err(db)?;
    }
    let (id, expires) = if new_session {
        let (id, expires) = create_session(g, account, &finish.session_public_key)?;
        st.own_session = Some(id);
        (id.to_vec(), expires)
    } else {
        (Vec::new(), 0)
    };
    drop(writing);
    if pending.counted {
        g.forgive_attempt(&pending.login);
    }
    g.touch_login(account);
    st.account = Some((account, Right::Password(password)));
    st.fresh_login = Some(pending.login);
    Ok((
        op::SESSION_REPLY,
        proto::encode(&proto::SessionReply {
            session_id: id,
            expires_at_ms: expires,
        }),
    ))
}

async fn session_proof(g: &Guichet, st: &mut ConnState, hh: &[u8; 32], body: &[u8]) -> Answer {
    let proof: proto::SessionProof = proto::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    if proof.session_id.len() != 16 {
        return Err(err(ErrorCode::Invalid));
    }
    let session = match g.writes.session(&proof.session_id) {
        Some(session) => session,
        None => {
            let row = sqlx::query("SELECT account_id, public_key, expires_hour FROM sessions WHERE id = $1")
                .bind(&proof.session_id)
                .fetch_optional(&g.pool)
                .await
                .map_err(db)?
                .ok_or(err(ErrorCode::Unauthorized))?;
            NewSession {
                account: row.try_get("account_id").map_err(db)?,
                public_key: row.try_get("public_key").map_err(db)?,
                expires_hour: row.try_get("expires_hour").map_err(db)?,
            }
        }
    };
    let expires = u64::try_from(session.expires_hour)
        .map_err(|_| err(ErrorCode::Unauthorized))?
        .saturating_mul(3_600_000);
    if expires <= now_ms() {
        return Err(err(ErrorCode::Unauthorized));
    }
    let key = MlDsa44Public::from_bytes(&session.public_key).map_err(|_| err(ErrorCode::Unauthorized))?;
    key.verify(&session_proof_message(hh), b"", &proof.signature)
        .map_err(|_| err(ErrorCode::Unauthorized))?;
    let account = session.account;
    // A device session proof is a login too.
    g.touch_login(account);
    let id = proof.session_id.as_slice().try_into().map_err(|_| err(ErrorCode::Invalid))?;
    st.account = Some((account, Right::Session(id)));
    Ok((
        op::SESSION_REPLY,
        proto::encode(&proto::SessionReply {
            session_id: proof.session_id,
            expires_at_ms: expires,
        }),
    ))
}

/// A household session changes key: the old key proves the
/// session, the new key proves possession, both over this channel. The row
/// moves to a new id only if it still holds the old key, so of two
/// rotations racing (a removed device against the others) one wins and the
/// other is refused.
async fn session_rotate(g: &Guichet, st: &mut ConnState, hh: &[u8; 32], body: &[u8]) -> Answer {
    let rotate: proto::SessionRotate = proto::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    if rotate.session_id.len() != 16 {
        return Err(err(ErrorCode::Invalid));
    }
    let new_key = MlDsa44Public::from_bytes(&rotate.new_public_key).map_err(|_| err(ErrorCode::Invalid))?;
    // A session of this window may still be pending in memory: written
    // first, with the others, so that the row moves here at once.
    let _writing = g.writes.hold().await;
    g.writes.flush_held(&g.pool).await.map_err(db)?;
    let row = sqlx::query("SELECT account_id, public_key, expires_hour FROM sessions WHERE id = $1")
        .bind(&rotate.session_id)
        .fetch_optional(&g.pool)
        .await
        .map_err(db)?;
    let Some(row) = row else {
        // The id is gone: either the session is no more, or this device
        // already rotated it and lost the answer.
        return session_rotate_replay(g, st, hh, &rotate, &new_key).await;
    };
    let expires = u64::try_from(row.try_get::<i64, _>("expires_hour").map_err(db)?)
        .map_err(|_| err(ErrorCode::Unauthorized))?
        .saturating_mul(3_600_000);
    if expires <= now_ms() {
        return Err(err(ErrorCode::Unauthorized));
    }
    let public: Vec<u8> = row.try_get("public_key").map_err(db)?;
    if ct_eq(&public, &rotate.new_public_key) {
        return Err(err(ErrorCode::Invalid));
    }
    let old_key = MlDsa44Public::from_bytes(&public).map_err(|_| err(ErrorCode::Unauthorized))?;
    let message = session_rotate_message(hh, &rotate.session_id, &rotate.new_public_key);
    old_key
        .verify(&message, b"", &rotate.old_signature)
        .and_then(|()| new_key.verify(&message, b"", &rotate.new_signature))
        .map_err(|_| err(ErrorCode::Unauthorized))?;
    let account: i64 = row.try_get("account_id").map_err(db)?;
    let id = qxp_core::kdf::random::<16>().map_err(|_| err(ErrorCode::Unavailable))?;
    let expires = session_expiry(g.session_ms);
    let moved = sqlx::query(
        "UPDATE sessions SET id = $1, public_key = $2, expires_hour = $3, previous_id = $4, previous_public = $5, rotated_hour = $6
         WHERE id = $7 AND public_key = $8",
    )
        .bind(&id[..])
        .bind(&rotate.new_public_key)
        .bind(hour_of(expires)?)
        .bind(&rotate.session_id)
        .bind(&public)
        .bind(current_hour())
        .bind(&rotate.session_id)
        .bind(&public)
        .execute(&g.pool)
        .await
        .map_err(db)?;
    if moved.rows_affected() != 1 {
        return Err(err(ErrorCode::Unauthorized));
    }
    // No `touch_login` here: a rotation is silent background
    // maintenance, not a sign of life of the account's owner. Only an
    // OPAQUE login or a session proof counts, so a rotation
    // alone cannot keep a forgotten account alive forever.
    st.account = Some((account, Right::Session(id)));
    st.own_session = Some(id);
    Ok((
        op::SESSION_REPLY,
        proto::encode(&proto::SessionReply {
            session_id: id.to_vec(),
            expires_at_ms: expires,
        }),
    ))
}

/// A rotation this Guichet already applied, sent again because its answer
/// was lost: the old session id names the row's previous id,
/// the new public key is the one it already holds, and both signatures
/// verify over this channel — the old one against the remembered previous
/// key, the new one against the current key. A former holder of the old
/// seed cannot produce the second signature, even if it knows the new
/// public key. The answer is the reply the device missed: the same session
/// id and expiry, no new rotation, nothing written.
async fn session_rotate_replay(g: &Guichet, st: &mut ConnState, hh: &[u8; 32], rotate: &proto::SessionRotate, new_key: &MlDsa44Public) -> Answer {
    let row = sqlx::query("SELECT id, account_id, public_key, expires_hour, previous_public, rotated_hour FROM sessions WHERE previous_id = $1")
        .bind(&rotate.session_id)
        .fetch_optional(&g.pool)
        .await
        .map_err(db)?
        .ok_or(err(ErrorCode::Unauthorized))?;
    let public: Vec<u8> = row.try_get("public_key").map_err(db)?;
    // The very same rotation only: another new key is another request.
    if !ct_eq(&public, &rotate.new_public_key) {
        return Err(err(ErrorCode::Unauthorized));
    }
    let previous: Option<Vec<u8>> = row.try_get("previous_public").map_err(db)?;
    let rotated: Option<i64> = row.try_get("rotated_hour").map_err(db)?;
    let (Some(previous), Some(rotated)) = (previous, rotated) else {
        return Err(err(ErrorCode::Unauthorized));
    };
    if rotated < current_hour().saturating_sub(SESSION_REPLAY_HOURS) {
        return Err(err(ErrorCode::Unauthorized));
    }
    let expires = u64::try_from(row.try_get::<i64, _>("expires_hour").map_err(db)?)
        .map_err(|_| err(ErrorCode::Unauthorized))?
        .saturating_mul(3_600_000);
    if expires <= now_ms() {
        return Err(err(ErrorCode::Unauthorized));
    }
    let old_key = MlDsa44Public::from_bytes(&previous).map_err(|_| err(ErrorCode::Unauthorized))?;
    let message = session_rotate_message(hh, &rotate.session_id, &rotate.new_public_key);
    old_key
        .verify(&message, b"", &rotate.old_signature)
        .and_then(|()| new_key.verify(&message, b"", &rotate.new_signature))
        .map_err(|_| err(ErrorCode::Unauthorized))?;
    let id: Vec<u8> = row.try_get("id").map_err(db)?;
    let own: [u8; 16] = id.clone().try_into().map_err(|_| err(ErrorCode::Invalid))?;
    let account: i64 = row.try_get("account_id").map_err(db)?;
    // A replay is the same silent maintenance: no login week either.
    st.account = Some((account, Right::Session(own)));
    st.own_session = Some(own);
    Ok((
        op::SESSION_REPLY,
        proto::encode(&proto::SessionReply {
            session_id: id,
            expires_at_ms: expires,
        }),
    ))
}

/// Ends a session its key signs for over this channel (a device that
/// adopted the household's session drops the one it logged in with).
async fn session_end(g: &Guichet, st: &mut ConnState, hh: &[u8; 32], body: &[u8]) -> Answer {
    let end: proto::SessionEnd = proto::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    if end.session_id.len() != 16 {
        return Err(err(ErrorCode::Invalid));
    }
    let _writing = g.writes.hold().await;
    g.writes.flush_held(&g.pool).await.map_err(db)?;
    let row = sqlx::query("SELECT public_key FROM sessions WHERE id = $1")
        .bind(&end.session_id)
        .fetch_optional(&g.pool)
        .await
        .map_err(db)?
        .ok_or(err(ErrorCode::Unauthorized))?;
    let public: Vec<u8> = row.try_get("public_key").map_err(db)?;
    let key = MlDsa44Public::from_bytes(&public).map_err(|_| err(ErrorCode::Unauthorized))?;
    key.verify(&session_end_message(hh, &end.session_id), b"", &end.signature)
        .map_err(|_| err(ErrorCode::Unauthorized))?;
    let deleted = sqlx::query("DELETE FROM sessions WHERE id = $1 AND public_key = $2")
        .bind(&end.session_id)
        .bind(&public)
        .execute(&g.pool)
        .await
        .map_err(db)?;
    if deleted.rows_affected() != 1 {
        return Err(err(ErrorCode::Unauthorized));
    }
    if st.own_session.is_some_and(|s| s[..] == end.session_id[..]) {
        st.own_session = None;
        st.account = None;
    }
    Ok((op::SESSION_REPLY, proto::encode(&proto::SessionReply { session_id: Vec::new(), expires_at_ms: 0 })))
}

async fn issue_tokens(g: &Guichet, st: &mut ConnState, hh: &[u8; 32], body: &[u8]) -> Answer {
    let account = authorized(g, st).await?;
    let req: proto::TokensRequest = proto::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    let context = u8::try_from(req.context)
        .ok()
        .and_then(Context::from_code)
        .ok_or(err(ErrorCode::Invalid))?;
    let today = today();
    if req.day != today && req.day != today + 1 {
        return Err(err(ErrorCode::Invalid));
    }
    let count = req.requests.len();
    if count == 0 || count > MAX_TOKENS_PER_REQUEST || req.requests.iter().any(|r| r.len() != TOKEN_REQUEST_LEN) {
        return Err(err(ErrorCode::Invalid));
    }
    let issuer = g.issuer(context, req.day).await.map_err(|_| err(ErrorCode::Unavailable))?;
    // The same generous free quota for every account (no
    // age), a burst guard per minute (in memory), and beyond the free
    // quota a proof of work per request instead of a hard cap.
    let burst = u32::try_from(count).unwrap_or(u32::MAX);
    g.charge_burst(account, context.code(), burst, false)
        .map_err(|wait| (ErrorCode::Quota, wait))?;
    if let Some(cap) = context.per_account_day() {
        // A hard cap, never lifted by a proof of work: creations and
        // reports fill the Poste's limits for everyone. Counted only with
        // a counter to bound it (a full map refuses).
        let issued = g.issued_tokens(account, context.code(), req.day);
        if issued.saturating_add(burst) > cap
            || !g.count_issued(account, context.code(), req.day, burst, false)
            || g.issued_tokens(account, context.code(), req.day) != issued.saturating_add(burst)
        {
            return Err((ErrorCode::Quota, 0));
        }
    } else if !g.count_issued(account, context.code(), req.day, burst, true) {
        let challenge = pow::tokens_challenge(hh, req.context, req.day, &req.requests);
        let required = (ErrorCode::PowRequired, u32::from(EXTRA_TOKENS_POW_BITS));
        if req.pow.is_empty() || st.token_pow_failed || st.token_pow_spent.contains(&challenge) {
            return Err(required);
        }
        let nonce = req.pow.clone();
        match crate::offload_or_shed(move || pow::verify(&challenge, EXTRA_TOKENS_POW_BITS, &nonce)).await {
            Ok(Some(true)) => {}
            Ok(_) => {
                st.token_pow_failed = true;
                return Err(required);
            }
            Err(crate::Shed) => return Err((ErrorCode::Unavailable, 1_000)),
        }
        st.token_pow_spent.push(challenge);
        g.count_issued(account, context.code(), req.day, burst, false);
    }
    // Counted only when tokens are issued (not for a request that is
    // answered with a proof of work to do).
    g.charge_burst(account, context.code(), burst, true)
        .map_err(|wait| (ErrorCode::Quota, wait))?;
    let requests = req.requests;
    let responses = crate::offload(move || {
        requests
            .iter()
            .map(|request| issuer.issue(request).map(|signed| signed.to_vec()))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .ok_or(err(ErrorCode::Unavailable))?
    .map_err(|_| err(ErrorCode::Invalid))?;
    Ok((op::TOKENS, proto::encode(&proto::TokensResponse { responses })))
}

/// Proofs of a badge the account holds, under this month's key. The
/// Guichet signs blinded requests: it learns which badge an account asked
/// for and when, never where the proof is shown.
async fn issue_badge(g: &Guichet, st: &mut ConnState, body: &[u8]) -> Answer {
    let account = authorized(g, st).await?;
    let req: proto::BadgeIssueRequest = proto::decode(body).map_err(|_| err(ErrorCode::Invalid))?;
    let today = today();
    let count = req.requests.len();
    if !badge::valid_badge(&req.badge)
        || req.month != badge::month_of_day(today)
        || count == 0
        || count > MAX_BADGE_REQUESTS
        || req.requests.iter().any(|r| r.len() != TOKEN_REQUEST_LEN)
    {
        return Err(err(ErrorCode::Invalid));
    }
    if !g.entitled(account, &req.badge, today).await.map_err(db)? {
        return Err(err(ErrorCode::Unauthorized));
    }
    let issuer = g.badge_issuer(&req.badge, req.month).await.map_err(|_| err(ErrorCode::Unavailable))?;
    if !g.count_badge_proofs(account, today, u32::try_from(count).unwrap_or(u32::MAX)) {
        let wait = 86_400_000 - now_ms() % 86_400_000;
        return Err((ErrorCode::Quota, u32::try_from(wait).unwrap_or(u32::MAX)));
    }
    let mut responses = Vec::with_capacity(count);
    for request in &req.requests {
        responses.push(issuer.issue(request).map_err(|_| err(ErrorCode::Invalid))?.to_vec());
    }
    Ok((op::TOKENS, proto::encode(&proto::TokensResponse { responses })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// During a registration wave the
    /// difficulty grew while a client solved, and the second answer asked
    /// more again; the client gave up. The announced difficulty holds.
    #[tokio::test]
    async fn the_announced_proof_of_work_difficulty_holds_on_the_channel() {
        let hh = [7u8; 32];
        let mut st = ConnState::default();
        assert_eq!(check_pow(&mut st, &hh, pow::Purpose::Register, "alice", 4, &[]).await, Err((ErrorCode::PowRequired, 4)));
        let nonce = pow::solve(&pow::challenge(pow::Purpose::Register, &hh, "alice"), 4).unwrap();
        // The hour's difficulty is now 9: the solution for 4 is accepted.
        assert_eq!(check_pow(&mut st, &hh, pow::Purpose::Register, "alice", 9, &nonce).await, Ok(()));
    }

    /// An easy proof asked for a registration, or for a login nobody
    /// attacked, does not open a login that needs a hard one.
    #[tokio::test]
    async fn an_easy_proof_of_work_opens_nothing_else_on_the_channel() {
        let hh = [7u8; 32];
        for (purpose, login) in [(pow::Purpose::Register, "alice"), (pow::Purpose::Login, "bob")] {
            let mut st = ConnState::default();
            assert_eq!(check_pow(&mut st, &hh, purpose, login, 4, &[]).await, Err((ErrorCode::PowRequired, 4)));
            assert_eq!(check_pow(&mut st, &hh, pow::Purpose::Login, "alice", 9, &[]).await, Err((ErrorCode::PowRequired, 9)));
        }
    }

    #[test]
    fn the_channel_waits_long_enough_for_a_solution() {
        // 2^bits evaluations at 10 ms each: beyond the 30 s idle timeout
        // from 12 bits on, bounded at 30 minutes.
        assert!(pow_wait_ms(10) < LIMITS.idle_ms);
        assert!(pow_wait_ms(15) > 300_000);
        assert_eq!(pow_wait_ms(20), 30 * 60_000);
        assert_eq!(pow_wait_ms(u8::MAX), 30 * 60_000);
    }

    #[test]
    fn logins_are_canonical_and_bounded() {
        assert_eq!(valid_login("  Alice "), Some("alice".into()));
        assert_eq!(valid_login("ab"), Some("ab".into()));
        assert_eq!(valid_login("a"), None);
        assert_eq!(valid_login("a b c"), None);
        assert_eq!(valid_login(&"x".repeat(65)), None);
        // NFKC: full-width letters fold to ASCII.
        assert_eq!(valid_login("ＡＬＩＣＥ"), Some("alice".into()));
    }
}

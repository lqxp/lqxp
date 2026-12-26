//! Sessions renew themselves: a device that is used is never
//! forced to log in again, on a single-device account as in a household.
//! The session slides for a year at each signed rotation; only a year
//! without any rotation, a logout or a device removal ends it.
//!
//! Time is simulated without faking a wall clock: the client's session
//! clocks and the server's session rows are moved back by the same
//! amount, so a year of use takes a few seconds (`age_session_by`, test
//! only). Everything else is real: PostgreSQL, the Noise channels, the
//! ML-DSA-44 signatures of SESSION_ROTATE.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{NativePlatform, Options, Planes};
use qxp_core::client::Client;
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_wire::body::ErrorCode;

const DAY_MS: u64 = 86_400_000;

fn client(planes: &Planes) -> Client {
    Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap()
}

/// Whether the Guichet still accepts this device's session.
async fn session_works(client: &mut Client) -> bool {
    client.refill_tokens(Context::Deposit, qxp_planes::today(), 1).await.is_ok()
}

fn session_id(client: &Client) -> [u8; 16] {
    client.state().session.as_ref().unwrap().id
}

/// Lets `days` pass: the device's session clocks and the session rows of
/// the Guichet grow older together, the pending ones written first.
async fn elapse(planes: &Planes, client: &mut Client, days: u64) {
    planes.guichet.flush_account_writes().await.unwrap();
    let mut db = planes.guichet_db().await;
    sqlx::query("UPDATE sessions SET expires_hour = expires_hour - $1")
        .bind(i64::try_from(days * 24).unwrap())
        .execute(&mut db)
        .await
        .unwrap();
    client.age_session_by(days * DAY_MS);
}

/// A single-device account, used for 400 days: the session rotates on its
/// own and the device is never logged out. Before this change nothing rotated a
/// session without a household, so this device was disconnected at the
/// expiry and had to log in with OPAQUE again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_device_used_for_four_hundred_days_never_logs_in_again() {
    let planes = Planes::start(Options { session_days: Some(365), tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("alice", "alice long password", "Alice").await.unwrap();
    assert!(phone.state().ext.household_seat.is_none(), "one device, no household");
    assert!(session_works(&mut phone).await);
    let first = session_id(&phone);
    let mut rotations = 0;
    for week in 1..=58 {
        elapse(&planes, &mut phone, 7).await;
        phone.maintenance().await.ok();
        assert!(phone.state().session.is_some(), "logged out after {} days", week * 7);
        if session_id(&phone) != first {
            rotations += 1;
        }
        if week % 4 == 0 {
            assert!(session_works(&mut phone).await, "the session died after {} days", week * 7);
        }
    }
    assert!(rotations >= 1, "400 days without a single rotation");
    assert!(session_works(&mut phone).await, "still logged in after 406 days");
    planes.cleanup().await;
}

/// Sessions of thirty days, as every server issued before this change: they are
/// renewed before their expiry instead of disconnecting a used device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thirty_day_sessions_rotate_before_they_expire() {
    let planes = Planes::start(Options { session_days: Some(30), tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("bruno", "bruno long password", "Bruno").await.unwrap();
    let first = session_id(&phone);
    let mut rotated = false;
    for step in 1..=23 {
        elapse(&planes, &mut phone, 2).await;
        phone.maintenance().await.ok();
        assert!(phone.state().session.is_some(), "logged out after {} days", step * 2);
        rotated |= session_id(&phone) != first;
        assert!(session_works(&mut phone).await, "the session died after {} days", step * 2);
    }
    assert!(rotated, "46 days and the session never rotated");
    planes.cleanup().await;
}

/// A schedule saved by a version before this change (30 to 31 days after the
/// login, possibly past the expiry) is drawn again inside the session's
/// lifetime: the old session is prolonged, no logout, no schema change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_legacy_schedule_past_the_expiry_is_drawn_again() {
    let planes = Planes::start(Options { session_days: Some(30), tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("carla", "carla long password", "Carla").await.unwrap();
    let expires = phone.state().session.as_ref().unwrap().expires_ms;
    let now = qxp_planes::now_ms();
    phone.set_session_rotate_at(expires + DAY_MS);
    phone.maintenance().await.ok();
    let at = phone.state().ext.session_rotate_at;
    assert!(at > now && at < expires, "the legacy schedule stands: at {at}, expires {expires}");
    let first = session_id(&phone);
    elapse(&planes, &mut phone, (at - now) / DAY_MS + 1).await;
    phone.maintenance().await.ok();
    assert_ne!(session_id(&phone), first, "the drawn rotation ran");
    // Now past the session's first expiry (the rotation ran around day
    // 8-16, these 25 days end around day 33-41): still logged in, with no
    // OPAQUE login. The server computes a new expiry from its own real
    // clock, so what proves the renewal is surviving that first expiry,
    // not comparing the two timestamps.
    elapse(&planes, &mut phone, 25).await;
    phone.maintenance().await.ok();
    assert!(session_works(&mut phone).await, "the old session was prolonged, not replaced by a login");
    planes.cleanup().await;
}

/// A year without any rotation is inactivity: the Guichet refuses the
/// session, the device learns it and only an OPAQUE login brings it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_idle_for_more_than_a_year_must_log_in_again() {
    let planes = Planes::start(Options { session_days: Some(365), tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("dora", "dora long password", "Dora").await.unwrap();
    elapse(&planes, &mut phone, 366).await;
    phone.maintenance().await.ok();
    assert!(phone.state().session.is_none(), "an expired session is not kept");
    assert!(!session_works(&mut phone).await);
    phone.login("dora", "dora long password").await.unwrap();
    assert!(session_works(&mut phone).await, "OPAQUE login gives a fresh session");
    planes.cleanup().await;
}

/// Just under a year without a rotation still works: the boundary is the
/// expiry, not an arbitrary shorter period.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_idle_for_less_than_a_year_is_still_logged_in() {
    let planes = Planes::start(Options { session_days: Some(365), tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("elia", "elia long password", "Elia").await.unwrap();
    elapse(&planes, &mut phone, 360).await;
    assert!(session_works(&mut phone).await, "360 days idle, the session still holds");
    planes.cleanup().await;
}

/// A device that kept a session the household rotated away (it was
/// removed) is refused as soon as it speaks to the Guichet again — its
/// due rotation among those requests — and stays logged out; the device
/// that rotated keeps working, and no extra session appears.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_is_refused_when_its_rotation_comes_due() {
    let planes = Planes::start(Options { session_days: Some(365), tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("farid", "farid long password", "Farid").await.unwrap();
    let mut removed = client(&planes);
    removed.adopt_household_session(&phone.household_session().unwrap()).await.unwrap();
    assert!(session_works(&mut removed).await);
    phone.rotate_household_session().await.unwrap();
    elapse(&planes, &mut removed, 7).await;
    removed.maintenance().await.ok();
    assert!(removed.state().session.is_none(), "the removed device learned it is logged out");
    assert_eq!(
        removed.refill_tokens(Context::Deposit, qxp_planes::today(), 1).await.err(),
        Some(CoreError::NotLoggedIn)
    );
    assert!(session_works(&mut phone).await, "the remaining device is untouched");
    planes.guichet.flush_account_writes().await.unwrap();
    let mut db = planes.guichet_db().await;
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions").fetch_one(&mut db).await.unwrap();
    assert_eq!(sessions, 1, "the removed device opened no session of its own");
    planes.cleanup().await;
}

/// Two holders of the same seed rotating at the same moment: the Guichet
/// moves the row once, one wins, the other is logged out as today.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_holders_of_the_same_seed_rotate_concurrently_and_one_loses() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("gina", "gina long password", "Gina").await.unwrap();
    let mut other = client(&planes);
    other.adopt_household_session(&phone.household_session().unwrap()).await.unwrap();
    let (a, b) = tokio::join!(phone.rotate_household_session(), other.rotate_household_session());
    let won = usize::from(a.is_ok()) + usize::from(b.is_ok());
    assert_eq!(won, 1, "one rotation wins: {a:?} {b:?}");
    let loser = if a.is_ok() { &mut other } else { &mut phone };
    assert_eq!(loser.refill_tokens(Context::Deposit, qxp_planes::today(), 1).await.err(), Some(CoreError::NotLoggedIn));
    let winner = if a.is_ok() { &mut phone } else { &mut other };
    assert!(session_works(winner).await);
    planes.cleanup().await;
}

/// Offline when the drawn time came: the rotation waits for the window
/// after the next feed connection, then runs and renews the
/// session, instead of firing milliseconds after the new connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_overdue_while_offline_runs_after_reconnecting() {
    let window = 2_000;
    let planes = Planes::start(Options { rotation_window_ms: window, tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("hugo", "hugo long password", "Hugo").await.unwrap();
    phone.maintenance().await.ok();
    assert!(phone.state().ext.session_rotate_at != 0, "the rotation is planned");
    let first = session_id(&phone);
    // Offline past the drawn time: no maintenance ran while it was due.
    elapse(&planes, &mut phone, 200).await;
    let feed = phone.connect_feed().await.unwrap();
    let at = phone.state().ext.session_rotate_at;
    let now = qxp_planes::now_ms();
    assert!(at >= now + window, "due at {at}, connection at {now}: the rotation would follow the connection");
    phone.maintenance().await.ok();
    assert_eq!(session_id(&phone), first, "no rotation within the window of a connection");
    // The window passes; the deferred rotation runs and the session lives.
    phone.age_session_by(at - qxp_planes::now_ms() + 1);
    phone.maintenance().await.ok();
    assert_ne!(session_id(&phone), first, "the deferred rotation ran");
    assert!(session_works(&mut phone).await);
    feed.close().await;
    planes.cleanup().await;
}

/// The retry of a failed rotation does not spin and does not log the
/// device out: after a network failure the schedule moves a little later,
/// and the next attempt renews the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_rotation_is_retried_without_logging_the_device_out() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("iris", "iris long password", "Iris").await.unwrap();
    phone.maintenance().await.ok();
    assert!(phone.state().ext.session_rotate_at != 0, "the rotation is planned");
    let first = session_id(&phone);
    elapse(&planes, &mut phone, 200).await;
    // Same device, a Guichet nothing answers on: the rotation fails.
    let mut unreachable = planes.client_config();
    unreachable.guichet_url = "ws://127.0.0.1:1/v2/guichet/rpc".into();
    let mut offline = Client::new(unreachable, NativePlatform::boxed(), Some(&phone.export_state().unwrap())).unwrap();
    offline.maintenance().await.ok();
    assert!(offline.state().session.is_some(), "a network failure is not a logout");
    assert_eq!(session_id(&offline), first);
    let retry_at = offline.state().ext.session_rotate_at;
    assert!(retry_at > qxp_planes::now_ms(), "the retry is scheduled, not immediate");
    assert!(retry_at <= qxp_planes::now_ms() + 60_000, "and it comes soon: {retry_at}");
    // Back online at the retry's time: the session rotates and lives.
    let mut back = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&offline.export_state().unwrap())).unwrap();
    back.age_session_by(retry_at - qxp_planes::now_ms() + 1);
    back.maintenance().await.ok();
    assert_ne!(session_id(&back), first, "the retried rotation ran");
    assert!(session_works(&mut back).await);
    planes.cleanup().await;
}

/// A stolen seed is useful for at most about a month, as
/// before this change — the rotation interval never exceeds 31 days even
/// though the session itself slides for a year.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotations_are_never_more_than_thirty_one_days_apart() {
    let planes = Planes::start(Options { session_days: Some(365), tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("mila", "mila long password", "Mila").await.unwrap();
    let mut last = session_id(&phone);
    let mut rotated_at = Vec::new();
    for day in 1..=100 {
        elapse(&planes, &mut phone, 1).await;
        phone.maintenance().await.ok();
        assert!(phone.state().session.is_some(), "logged out on day {day}");
        if session_id(&phone) != last {
            last = session_id(&phone);
            rotated_at.push(day);
        }
    }
    assert!(rotated_at.len() >= 3, "100 days, only {rotated_at:?}");
    let first = *rotated_at.first().unwrap();
    assert!(first <= 32, "the first rotation came on day {first}");
    for pair in rotated_at.windows(2) {
        // One day of detection slack: the test looks once a day.
        assert!(pair[1] - pair[0] <= 32, "rotations on days {rotated_at:?}");
    }
    assert!(session_works(&mut phone).await);
    planes.cleanup().await;
}

/// The server applied the rotation but the SESSION_REPLY
/// was lost on the wire. The device replays the very same rotation (same
/// old id, same new key) and gets the same reply, instead of being
/// logged out because its old key no longer matches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_rotation_reply_does_not_log_the_device_out() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("noam", "noam long password", "Noam").await.unwrap();
    let before = session_id(&phone);
    phone.rotate_session_dropping_reply().await.unwrap();
    assert_eq!(session_id(&phone), before, "the reply was lost: the old session is still held");
    planes.guichet.flush_account_writes().await.unwrap();
    let applied: Vec<u8> = {
        let mut db = planes.guichet_db().await;
        sqlx::query_scalar("SELECT id FROM sessions").fetch_one(&mut db).await.unwrap()
    };
    assert_ne!(applied, before.to_vec(), "the Guichet did apply the rotation");
    // The next attempt must not log the device out, and must land on the
    // session the Guichet already has.
    phone.rotate_household_session().await.unwrap();
    assert_eq!(session_id(&phone).to_vec(), applied, "the replay got the same session id");
    assert!(session_works(&mut phone).await, "still logged in after the lost reply");
    planes.cleanup().await;
}

/// A former holder of the old seed cannot use
/// the replay to come back. It knows the old id, the old seed and even
/// the new public key (a leak), but not the new seed: without the second
/// signature the replay is refused, and so is a replay naming another
/// new key. A well-formed replay is the only one answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_former_holder_cannot_replay_a_rotation_without_the_new_key() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use qxp_core::client::rpc::Rpc;
    use qxp_core::noise::StaticPublic;
    use qxp_core::proto;
    use qxp_core::sig::MlDsa44Key;
    use qxp_wire::{op, Plane};

    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("omer", "omer long password", "Omer").await.unwrap();
    let old = phone.state().session.clone().unwrap();
    let old_key = MlDsa44Key::from_seed(&old.seed);
    phone.rotate_session_dropping_reply().await.unwrap();
    planes.guichet.flush_account_writes().await.unwrap();
    let (applied_id, new_public): (Vec<u8>, Vec<u8>) = {
        let mut db = planes.guichet_db().await;
        let row = sqlx::query("SELECT id, public_key FROM sessions").fetch_one(&mut db).await.unwrap();
        (sqlx::Row::get(&row, "id"), sqlx::Row::get(&row, "public_key"))
    };

    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.guichet_static).unwrap()).unwrap();
    let mut g = Rpc::open(NativePlatform::boxed().as_ref(), &format!("{}/v2/guichet/rpc", planes.ws_base), Plane::Guichet, &key)
        .await
        .unwrap();
    let hh = g.handshake_hash();
    // The attacker signs with the old key, as a replay needs, but the
    // second signature comes from a key it chose, not the new one.
    let message = session_rotate_message(&hh, &old.id, &new_public);
    let liar = MlDsa44Key::generate().unwrap();
    let forged = proto::encode(&proto::SessionRotate {
        session_id: old.id.to_vec(),
        new_public_key: new_public.clone(),
        old_signature: old_key.sign(&message, b"").unwrap().to_vec(),
        new_signature: liar.sign(&message, b"").unwrap().to_vec(),
    });
    assert_eq!(g.call(op::SESSION_ROTATE, &forged).await.unwrap_err(), CoreError::Remote(ErrorCode::Unauthorized as u16));
    // A replay naming a different new key is not this rotation either.
    let other = MlDsa44Key::generate().unwrap();
    let message = session_rotate_message(&hh, &old.id, &other.public());
    let different = proto::encode(&proto::SessionRotate {
        session_id: old.id.to_vec(),
        new_public_key: other.public().to_vec(),
        old_signature: old_key.sign(&message, b"").unwrap().to_vec(),
        new_signature: other.sign(&message, b"").unwrap().to_vec(),
    });
    assert_eq!(g.call(op::SESSION_ROTATE, &different).await.unwrap_err(), CoreError::Remote(ErrorCode::Unauthorized as u16));
    g.close().await;
    // The legitimate device still gets its session back.
    phone.rotate_household_session().await.unwrap();
    assert_eq!(session_id(&phone).to_vec(), applied_id);
    assert!(session_works(&mut phone).await);
    planes.cleanup().await;
}

/// Only transport failures retry within seconds. Any other
/// error backs off exponentially with jitter, capped at a few hours, so
/// a server that keeps refusing is not hammered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_transport_failure_backs_off_up_to_a_few_hours() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("pia", "pia long password", "Pia").await.unwrap();
    phone.maintenance().await.ok();
    let delay = |c: &Client| c.state().ext.session_rotate_at.saturating_sub(qxp_planes::now_ms());
    for _ in 0..3 {
        phone.session_rotation_failed(true);
        assert!(delay(&phone) <= 30_000, "transport: a fast retry, not a backoff");
    }
    let mut delays = Vec::new();
    for _ in 0..20 {
        phone.session_rotation_failed(false);
        let d = delay(&phone);
        assert!(d <= 4 * 3_600_000 + 2_000, "capped at four hours: {d}");
        delays.push(d);
    }
    assert!(*delays.iter().max().unwrap() > 30_000, "no backoff at all: {delays:?}");
    planes.cleanup().await;
}

/// The rotation of a device without a household refuses the old seed it
/// left behind: a copy of it cannot be used any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_device_rotation_refuses_the_old_seed() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("quinn", "quinn long password", "Quinn").await.unwrap();
    let old = phone.household_session().unwrap();
    phone.maintenance().await.ok();
    elapse(&planes, &mut phone, 200).await;
    phone.maintenance().await.ok();
    assert!(session_works(&mut phone).await, "the device rotated and is still logged in");
    let mut thief = client(&planes);
    thief.adopt_household_session(&old).await.unwrap();
    assert!(!session_works(&mut thief).await, "the pre-rotation seed is dead");
    planes.cleanup().await;
}

/// Two clones of one account, neither in a household, whose rotations
/// come due together: exactly one wins, the other learns it is logged
/// out and only the winner's session works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_clones_without_a_household_rotate_and_exactly_one_wins() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("rafi", "rafi long password", "Rafi").await.unwrap();
    let mut clone = client(&planes);
    clone.adopt_household_session(&phone.household_session().unwrap()).await.unwrap();
    for c in [&mut phone, &mut clone] {
        c.maintenance().await.ok();
        c.set_session_rotate_at(qxp_planes::now_ms() - 1);
    }
    let (a, b) = tokio::join!(phone.maintenance(), clone.maintenance());
    drop((a, b));
    let (a_ok, b_ok) = (session_works(&mut phone).await, session_works(&mut clone).await);
    assert_ne!(a_ok, b_ok, "exactly one winner: {a_ok} {b_ok}");
    let loser = if a_ok { &clone } else { &phone };
    assert!(loser.state().session.is_none(), "the loser knows it is logged out");
    planes.cleanup().await;
}

/// A device that logged in on its own, then rotated (still its own
/// session), then adopted the household's: the session it ends is the
/// rotated one, so the Guichet keeps exactly one session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adopting_after_a_rotation_ends_the_rotated_own_session() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut authority = client(&planes);
    authority.register("sara", "sara long password", "Sara").await.unwrap();
    let mut phone = client(&planes);
    phone.login("sara", "sara long password").await.unwrap();
    assert_eq!(phone.state().ext.unshared_session, Some(session_id(&phone)));
    phone.maintenance().await.ok();
    elapse(&planes, &mut phone, 200).await;
    phone.maintenance().await.ok();
    assert_eq!(
        phone.state().ext.unshared_session,
        Some(session_id(&phone)),
        "the rotation kept track of the device's own session"
    );
    planes.guichet.flush_account_writes().await.unwrap();
    let mut db = planes.guichet_db().await;
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions").fetch_one(&mut db).await.unwrap();
    assert_eq!(before, 2, "the household's and this device's own");
    drop(db);
    phone.adopt_household_session(&authority.household_session().unwrap()).await.unwrap();
    let mut db = planes.guichet_db().await;
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions").fetch_one(&mut db).await.unwrap();
    assert_eq!(after, 1, "the rotated own session was ended, not left behind");
    assert!(session_works(&mut phone).await && session_works(&mut authority).await);
    planes.cleanup().await;
}

/// The replay memory is short: a rotation remembered for more
/// than seven days is not replayed any more, so the old key it keeps is
/// not an open-ended way back in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_replay_is_only_accepted_for_seven_days() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("tess", "tess long password", "Tess").await.unwrap();
    phone.rotate_session_dropping_reply().await.unwrap();
    let mut db = planes.guichet_db().await;
    sqlx::query("UPDATE sessions SET rotated_hour = rotated_hour - 8 * 24").execute(&mut db).await.unwrap();
    drop(db);
    assert_eq!(phone.rotate_household_session().await.err(), Some(CoreError::NotLoggedIn));
    planes.cleanup().await;
}

/// Minimisation (review): the hourly purge forgets the last rotation of a
/// session as soon as a replay of it would be refused anyway — the old id
/// and the old public key are not kept past their use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_replay_memory_is_erased_once_its_window_has_passed() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("ulf", "ulf long password", "Ulf").await.unwrap();
    phone.rotate_session_dropping_reply().await.unwrap();
    let mut db = planes.guichet_db().await;
    let remembered: Option<Vec<u8>> = sqlx::query_scalar("SELECT previous_id FROM sessions").fetch_one(&mut db).await.unwrap();
    assert!(remembered.is_some(), "the last rotation is remembered while a replay may come");
    // The rotation is now older than the replay window; the session is
    // still valid and must survive the purge, its replay memory must not.
    sqlx::query("UPDATE sessions SET rotated_hour = rotated_hour - 8 * 24").execute(&mut db).await.unwrap();
    drop(db);
    planes.guichet.purge_expired_sessions().await;
    let mut db = planes.guichet_db().await;
    let row = sqlx::query("SELECT previous_id, previous_public, rotated_hour FROM sessions").fetch_one(&mut db).await.unwrap();
    let (a, b, c): (Option<Vec<u8>>, Option<Vec<u8>>, Option<i64>) =
        (sqlx::Row::get(&row, "previous_id"), sqlx::Row::get(&row, "previous_public"), sqlx::Row::get(&row, "rotated_hour"));
    assert_eq!((a, b, c), (None, None, None), "the old key is forgotten with its window");
    let alive: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions").fetch_one(&mut db).await.unwrap();
    assert_eq!(alive, 1, "the session itself is not expired and stays");
    drop(db);
    assert_eq!(phone.rotate_household_session().await.err(), Some(CoreError::NotLoggedIn));
    planes.cleanup().await;
}

// ---- raw rotations: a replay is answered only for the last rotation ----

use qxp_core::client::account::{session_end_message, session_rotate_message};
use qxp_core::client::rpc::Rpc;
use qxp_core::proto;
use qxp_core::sig::MlDsa44Key;

async fn raw_guichet(planes: &Planes) -> Rpc {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use qxp_core::noise::StaticPublic;
    use qxp_wire::Plane;
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.guichet_static).unwrap()).unwrap();
    Rpc::open(NativePlatform::boxed().as_ref(), &format!("{}/v2/guichet/rpc", planes.ws_base), Plane::Guichet, &key)
        .await
        .unwrap()
}

/// A rotation on a raw channel, with keys the test chooses: it knows both
/// seeds, so it can send the same rotation again later.
async fn raw_rotate(rpc: &mut Rpc, old_id: &[u8], old_key: &MlDsa44Key, new_key: &MlDsa44Key) -> Result<proto::SessionReply, CoreError> {
    let message = session_rotate_message(&rpc.handshake_hash(), old_id, &new_key.public());
    let body = proto::encode(&proto::SessionRotate {
        session_id: old_id.to_vec(),
        new_public_key: new_key.public().to_vec(),
        old_signature: old_key.sign(&message, b"").unwrap().to_vec(),
        new_signature: new_key.sign(&message, b"").unwrap().to_vec(),
    });
    let r = rpc.call(qxp_wire::op::SESSION_ROTATE, &body).await?;
    Ok(proto::decode(&r.body).unwrap())
}

/// Only the last rotation can be replayed: once the session moved on, the
/// older rotation's old id is no longer remembered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_is_refused_after_a_later_rotation() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("vera", "vera long password", "Vera").await.unwrap();
    let s0 = phone.state().session.clone().unwrap();
    let k0 = MlDsa44Key::from_seed(&s0.seed);
    let k1 = MlDsa44Key::generate().unwrap();
    let k2 = MlDsa44Key::generate().unwrap();
    let mut rpc = raw_guichet(&planes).await;
    raw_rotate(&mut rpc, &s0.id, &k0, &k1).await.unwrap();
    let second = raw_rotate(&mut rpc, &s0.id, &k0, &k1).await.unwrap();
    let id1: [u8; 16] = second.session_id.clone().try_into().unwrap();
    let third = raw_rotate(&mut rpc, &id1, &k1, &k2).await.unwrap();
    // The first rotation is two rotations old now: refused.
    assert_eq!(raw_rotate(&mut rpc, &s0.id, &k0, &k1).await.unwrap_err(), CoreError::Remote(ErrorCode::Unauthorized as u16));
    // The last one is still the one replayed, with the same answer: the
    // refusal above is not a blanket refusal of replays.
    let again = raw_rotate(&mut rpc, &id1, &k1, &k2).await.unwrap();
    assert_eq!(again.session_id, third.session_id);
    assert_eq!(again.expires_at_ms, third.expires_at_ms);
    rpc.close().await;
    planes.cleanup().await;
}

/// A session that was ended has no rotation to replay any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_is_refused_after_the_session_ended() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("wade", "wade long password", "Wade").await.unwrap();
    let s0 = phone.state().session.clone().unwrap();
    let k0 = MlDsa44Key::from_seed(&s0.seed);
    let k1 = MlDsa44Key::generate().unwrap();
    let mut rpc = raw_guichet(&planes).await;
    let rotated = raw_rotate(&mut rpc, &s0.id, &k0, &k1).await.unwrap();
    let id1: [u8; 16] = rotated.session_id.clone().try_into().unwrap();
    let end = proto::SessionEnd {
        session_id: id1.to_vec(),
        signature: k1.sign(&session_end_message(&rpc.handshake_hash(), &id1), b"").unwrap().to_vec(),
    };
    rpc.call(qxp_wire::op::SESSION_END, &proto::encode(&end)).await.unwrap();
    assert_eq!(raw_rotate(&mut rpc, &s0.id, &k0, &k1).await.unwrap_err(), CoreError::Remote(ErrorCode::Unauthorized as u16));
    rpc.close().await;
    planes.cleanup().await;
}

/// An expired session cannot be brought back by replaying its rotation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_is_refused_once_the_session_expired() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("xena", "xena long password", "Xena").await.unwrap();
    let s0 = phone.state().session.clone().unwrap();
    let k0 = MlDsa44Key::from_seed(&s0.seed);
    let k1 = MlDsa44Key::generate().unwrap();
    let mut rpc = raw_guichet(&planes).await;
    raw_rotate(&mut rpc, &s0.id, &k0, &k1).await.unwrap();
    let mut db = planes.guichet_db().await;
    // Really expired: subtracting a few hours would still leave most of
    // the year of this session.
    sqlx::query("UPDATE sessions SET expires_hour = 0").execute(&mut db).await.unwrap();
    drop(db);
    assert_eq!(raw_rotate(&mut rpc, &s0.id, &k0, &k1).await.unwrap_err(), CoreError::Remote(ErrorCode::Unauthorized as u16));
    rpc.close().await;
    planes.cleanup().await;
}

/// Transport errors retry fast only while they are few: repeated ones
/// back off with the same cap as any other error, and only a successful
/// rotation resets the count — a transport error does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_transport_failures_back_off_and_only_success_resets_the_count() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("yann", "yann long password", "Yann").await.unwrap();
    phone.maintenance().await.ok();
    let delay = |c: &Client| c.state().ext.session_rotate_at.saturating_sub(qxp_planes::now_ms());
    for _ in 0..3 {
        phone.session_rotation_failed(true);
        assert!(delay(&phone) <= 30_000, "the first transport failures retry fast");
    }
    assert_eq!(phone.session_rotation_failure_count(), 3, "a transport failure is not a reset");
    let mut delays = Vec::new();
    for _ in 0..20 {
        phone.session_rotation_failed(true);
        let d = delay(&phone);
        assert!(d <= 4 * 3_600_000 + 2_000, "capped at four hours: {d}");
        delays.push(d);
    }
    assert!(*delays.iter().max().unwrap() > 30_000, "transport failures never backed off: {delays:?}");
    let before = phone.session_rotation_failure_count();
    phone.session_rotation_failed(false);
    assert_eq!(phone.session_rotation_failure_count(), before + 1, "the count keeps growing across error kinds");
    // A real rotation succeeds: only then the count starts over.
    phone.rotate_household_session().await.unwrap();
    assert_eq!(phone.session_rotation_failure_count(), 0);
    planes.cleanup().await;
}

/// meets : a silent rotation is **not** account activity. An
/// account whose owner has not logged in for 180 days is deleted even if
/// a forgotten, still powered-on device just rotated its session — the
/// rotation alone must not keep it alive forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_rotation_does_not_keep_a_forgotten_account_alive() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("zelda", "zelda long password", "Zelda").await.unwrap();
    let forgotten = qxp_planes::guichet::week_of_day(qxp_planes::today()) - 40;
    // Write the registration's own login week first: the batched write
    // would otherwise still hold this week's value and put it back
    // over the old week the test stores, which is a harness artefact, not
    // account activity.
    planes.guichet.flush_account_writes().await.unwrap();
    let mut db = planes.guichet_db().await;
    sqlx::query("UPDATE accounts SET last_login_week = $1").bind(forgotten).execute(&mut db).await.unwrap();
    drop(db);
    // The only thing the abandoned device does: its monthly rotation.
    phone.rotate_household_session().await.unwrap();
    planes.guichet.flush_account_writes().await.unwrap();
    let mut db = planes.guichet_db().await;
    let week: i32 = sqlx::query_scalar("SELECT last_login_week FROM accounts").fetch_one(&mut db).await.unwrap();
    assert_eq!(week, forgotten, "a rotation is not a login");
    drop(db);
    let deleted = planes.guichet.purge_inactive_accounts().await.unwrap();
    assert_eq!(deleted, 1, "the forgotten account is deleted, rotation or not");
    planes.cleanup().await;
}

/// The other half: a device that is used proves its session
/// on its ordinary Guichet requests, and that still counts. An active
/// user who never has to do an OPAQUE login again keeps their account.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_active_device_session_proof_keeps_the_account_alive() {
    let planes = Planes::start(Options { tokens_per_minute: 10_000, ..Options::default() }).await;
    let mut phone = client(&planes);
    phone.register("yannick", "yannick long password", "Yannick").await.unwrap();
    let forgotten = qxp_planes::guichet::week_of_day(qxp_planes::today()) - 40;
    // Write the registration's own login week first: the batched write
    // would otherwise still hold this week's value and put it back
    // over the old week the test stores, which is a harness artefact, not
    // account activity.
    planes.guichet.flush_account_writes().await.unwrap();
    let mut db = planes.guichet_db().await;
    sqlx::query("UPDATE accounts SET last_login_week = $1").bind(forgotten).execute(&mut db).await.unwrap();
    drop(db);
    // An ordinary request of a device in use: a session proof.
    phone.refill_tokens(Context::Deposit, qxp_planes::today(), 1).await.unwrap();
    let deleted = planes.guichet.purge_inactive_accounts().await.unwrap();
    assert_eq!(deleted, 0, "a used device is activity: the account stays");
    let mut db = planes.guichet_db().await;
    let week: i32 = sqlx::query_scalar("SELECT last_login_week FROM accounts").fetch_one(&mut db).await.unwrap();
    assert_ne!(week, forgotten, "the session proof refreshed the login week");
    planes.cleanup().await;
}

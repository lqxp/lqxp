//! One PostgreSQL database, one schema and one login role per plane.
//!
//! The Guichet role owns `guichet`, the Poste role owns `poste`, the
//! Vitrine role owns `vitrine`; none of them may use another plane's
//! schema, so a plane cannot read what it must not know (the Poste never
//! sees an account) even inside one process. A plane connects with
//! its own role, `search_path` set to its schema, and refuses to start when
//! its role can reach another plane's schema (a superuser, a shared role,
//! a stray grant). Its migrations run in its schema (`_sqlx_migrations`
//! included).

use std::str::FromStr;

use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgConnection, PgPool, PgPoolOptions};
use sqlx::{Connection, Row};

use crate::{PlaneError, PlaneResult};

/// The schema of a plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Schema {
    Guichet,
    Poste,
    Vitrine,
}

impl Schema {
    pub const ALL: [Self; 3] = [Self::Guichet, Self::Poste, Self::Vitrine];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Guichet => "guichet",
            Self::Poste => "poste",
            Self::Vitrine => "vitrine",
        }
    }
}

/// Connection options of a plane: its role's URL, its schema only.
pub fn options(url: &str, schema: Schema) -> PlaneResult<PgConnectOptions> {
    Ok(PgConnectOptions::from_str(url)?.options([("search_path", schema.name())]))
}

/// Longest wait for a pooled connection: past it the request fails with
/// `UNAVAILABLE` instead of queueing behind a stalled database (sqlx waits
/// 30 s by default).
pub const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest statement of a plane (lock waits included), unless the
/// configuration sets another.
pub const STATEMENT_TIMEOUT_MS: u64 = 30_000;

/// The logs a plane keeps both in the database and in memory. A plane has
/// one writer for each, but the outcome of its last commit can be unknown
/// (the connection broke, or the request was dropped, while it waited for
/// the answer): the commit may even be still under way in the database.
///
/// Every transaction that adds to a log holds the log's lock shared until
/// it ends ([`LogLock::write`]). To read back what became of the last one,
/// the plane takes it alone ([`LogLock::settle`]): once it has it, every
/// earlier transaction is committed or gone, and what is read is final.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLock {
    Feed,
    Channels,
    Vitrine,
}

impl LogLock {
    /// Key of the advisory lock (of the database: the planes share one).
    #[must_use]
    pub const fn key(self) -> i64 {
        // "qxplog" and a number.
        0x7178_706c_6f67_0000
            + match self {
                Self::Feed => 1,
                Self::Channels => 2,
                Self::Vitrine => 3,
            }
    }

    /// First statement of a transaction that adds to the log.
    pub async fn write(self, tx: &mut PgConnection) -> sqlx::Result<()> {
        sqlx::query("SELECT pg_advisory_xact_lock_shared($1)").bind(self.key()).execute(tx).await?;
        Ok(())
    }

    /// First statement of a transaction that reads back the log.
    pub async fn settle(self, tx: &mut PgConnection) -> sqlx::Result<()> {
        sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(self.key()).execute(tx).await?;
        Ok(())
    }

    /// Waits until every transaction that added to the log is over, and
    /// lets the lock go. For a reader that alone starts such transactions
    /// for what it reads: none is under way after this.
    pub async fn wait(self, pool: &PgPool) -> sqlx::Result<()> {
        let mut tx = pool.begin().await?;
        self.settle(&mut tx).await?;
        tx.commit().await
    }
}

/// Days a date that jumped has to go on, day after day, before the purges
/// follow it: somebody would have set a wrong one right.
const DAYS_TO_TRUST: u32 = 7;
/// Longest jump forward, in days, that the purges follow alone: the size of
/// a real outage. The operator confirms a longer one.
const LONGEST_OUTAGE: u32 = 30;
/// A token of day d is accepted on d and d + 1; its nonce is deleted when
/// the purges reach d + this many days.
pub(crate) const SPENT_TOKENS_KEPT: u32 = 3;
const DAY_MS: u64 = 86_400_000;

/// The date the retention purges go by. A machine that starts with a wrong
/// date must delete nothing early, and one that was off must delete again
/// what is past its time, restarts or not.
///
/// The purges follow the clock as long as it moves by a day at most
/// between two looks. After any other jump, only the days the server lived
/// through since count: what is deleted is then out of date whatever the
/// true date is. Once the new date went on for [`DAYS_TO_TRUST`] days the
/// purges follow it, unless it is more than [`LONGEST_OUTAGE`] days ahead:
/// then only `qxp confirm-date` makes them. The log says so once a
/// day, and after each start.
///
/// One clock for all planes; the Guichet stores it (five day numbers of
/// the server, nothing about anyone).
#[derive(Debug)]
pub struct PurgeClock(std::sync::Mutex<Watched>);

#[derive(Debug)]
struct Watched {
    days: PurgeDays,
    /// Day of the last warning of this process.
    warned: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PurgeDays {
    /// Last day the date was trusted.
    trusted: u32,
    /// Last day seen; another one than `trusted` while the date is in doubt.
    latest: u32,
    /// Changes of day seen since the date is in doubt.
    seen: u32,
    /// Latest day the purges ever went by.
    newest: u32,
    /// Token keys up to this day are of the date as it is now
    /// ([`PurgeClock::spent_and_forgotten`]).
    renewed: u32,
}

impl PurgeDays {
    const fn at(day: u32) -> Self {
        Self { trusted: day, latest: day, seen: 0, newest: day, renewed: 0 }
    }

    fn trust(&mut self, day: u32) {
        (self.trusted, self.latest, self.seen) = (day, day, 0);
    }

    /// The purges go by `day`: what they forgot before says nothing of the
    /// keys any more.
    fn reach(&mut self, day: u32) {
        if day > self.newest {
            (self.newest, self.renewed) = (day, 0);
        }
    }

    const fn in_doubt(self) -> bool {
        self.latest != self.trusted
    }

    fn follows_from_trusted(self, today: u32) -> bool {
        today == self.trusted || today == self.trusted.saturating_add(1)
    }

    /// The last day that is certainly not after the true one. The first
    /// change of day may have come a minute after the jump.
    fn certain(self) -> u32 {
        self.trusted.saturating_add(self.seen.saturating_sub(1))
    }

    /// Whether the date is further ahead than an outage explains.
    fn too_far(self) -> bool {
        self.latest.saturating_sub(self.trusted).saturating_sub(self.seen) > LONGEST_OUTAGE
    }

    fn see(&mut self, today: u32) {
        if self.follows_from_trusted(today) {
            self.trust(today);
            return;
        }
        if self.in_doubt() {
            match today.checked_sub(self.latest) {
                Some(0) => return,
                // Off for some days: it counts for one.
                Some(1..=DAYS_TO_TRUST) => {
                    self.seen += 1;
                    self.latest = today;
                    if self.seen >= DAYS_TO_TRUST && !self.too_far() {
                        self.trust(today);
                    }
                    return;
                }
                // Another jump: what was lived through stays.
                _ => {
                    self.trust(self.certain());
                    if self.follows_from_trusted(today) {
                        self.trust(today);
                        return;
                    }
                }
            }
        }
        self.latest = today;
    }

    /// What the operator has to know while the date is in doubt.
    fn warning(self) -> String {
        let date = crate::channel_admin::date_of_day;
        let mut said = format!(
            "the date jumped: it is {} and the purges go by {}. If this date is wrong, set it right. ",
            date(self.latest),
            date(self.certain().min(self.latest))
        );
        if self.too_far() {
            said.push_str("If it is right, run `qxp confirm-date`: the purges never follow a jump of more than 30 days alone");
        } else {
            let left = DAYS_TO_TRUST.saturating_sub(self.seen);
            said.push_str(&format!("The purges follow it from {}", date(self.latest.saturating_add(left))));
        }
        said
    }
}

impl PurgeClock {
    const fn new(days: PurgeDays) -> Self {
        Self(std::sync::Mutex::new(Watched { days, warned: None }))
    }

    /// A clock that last ran on `day`.
    #[must_use]
    pub const fn last_run(day: u32) -> Self {
        Self::new(PurgeDays::at(day))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Watched> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn days(&self) -> PurgeDays {
        self.lock().days
    }

    /// The time (milliseconds) the purges go by when the clock says `now`:
    /// never later than `now`.
    pub fn time(&self, now: u64) -> u64 {
        let (time, said) = self.look(now);
        if let Some(said) = said {
            tracing::error!("{said}");
        }
        time
    }

    /// [`Self::time`], and what to log.
    fn look(&self, now: u64) -> (u64, Option<String>) {
        let today = qxp_core::client::day_of(now);
        let mut watched = self.lock();
        let before = watched.days;
        watched.days.see(today);
        let days = watched.days;
        let (mut time, mut said) = (now, None);
        if days.in_doubt() {
            time = now.min(u64::from(days.certain()) * DAY_MS);
            if watched.warned != Some(today) {
                watched.warned = Some(today);
                said = Some(days.warning());
            }
        } else if before.in_doubt() {
            watched.warned = None;
            said = Some(format!("the purges follow the date again: {}", crate::channel_admin::date_of_day(today)));
        }
        watched.days.reach(qxp_core::client::day_of(time));
        (time, said)
    }

    /// As [`Self::time`], in days since 1970.
    pub fn day(&self, now: u64) -> u32 {
        qxp_core::client::day_of(self.time(now))
    }

    /// The day to date a use of an account by: with the date set back, that
    /// of the days before, or the account would be long unused once the
    /// date is right again.
    pub(crate) fn day_of_use(&self, now: u64) -> u32 {
        self.time(now);
        let days = self.days();
        if days.in_doubt() { days.certain().max(qxp_core::client::day_of(now)) } else { qxp_core::client::day_of(now) }
    }

    /// The date is right, the operator says so.
    pub(crate) fn confirm(&self, today: u32) {
        let mut watched = self.lock();
        watched.days.trust(today);
        watched.days.reach(today);
    }

    /// Takes the word of the operator from `stored`, written by `qxp
    /// confirm-date` since: it trusts the date, this clock does not.
    pub(crate) fn hear(&self, stored: &Self, now: u64) {
        let (today, stored) = (qxp_core::client::day_of(now), stored.days());
        if self.days().in_doubt() && !stored.in_doubt() && stored.follows_from_trusted(today) {
            self.confirm(today);
        }
    }

    /// The days whose tokens can be spent now, or will be issued next,
    /// while the nonces of those spent under a later date are deleted: the
    /// date went back. Their keys have to be replaced, once each.
    pub(crate) fn spent_and_forgotten(&self, today: u32, days_ahead: u32) -> std::ops::RangeInclusive<u32> {
        let days = self.days();
        let last = (today + days_ahead).min(days.newest.saturating_sub(SPENT_TOKENS_KEPT));
        let mut first = today.saturating_sub(1);
        if days.renewed <= today + days_ahead {
            first = first.max(days.renewed + 1);
        }
        first..=last
    }

    /// The keys of the days up to `day` are of the date as it is now.
    pub(crate) fn keys_renewed(&self, day: u32) {
        self.lock().days.renewed = day;
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let d = self.days();
        [d.trusted, d.latest, d.seen, d.newest, d.renewed].iter().flat_map(|d| d.to_be_bytes()).collect()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let day = |i: usize| Some(u32::from_be_bytes(bytes.get(i * 4..i * 4 + 4)?.try_into().ok()?));
        let days = PurgeDays { trusted: day(0)?, latest: day(1)?, seen: day(2)?, newest: day(3)?, renewed: day(4)? };
        (bytes.len() == 20).then(|| Self::new(days))
    }
}

/// A database with a migration this program does not have was written by a
/// newer one, whose data must not be lost because an older one was started.
/// Before the first release, one made before the migrations were squashed
/// looks the same, or has another checksum for version 1.
fn old_schema(e: sqlx::migrate::MigrateError) -> PlaneError {
    use sqlx::migrate::MigrateError;
    match e {
        MigrateError::VersionMissing(_) => PlaneError::State(
            "this database was written by a newer version of qxp: start that version or a later one. Do NOT drop the database, its data is good. (Only a test database from before D-188 has to be made again)",
        ),
        MigrateError::VersionMismatch(1) => PlaneError::State(
            "the first migration of this database is not the one of this version: it comes from a pre-release build whose schema is gone (D-188) or from another program. Check database_url; do not drop a database whose data you need",
        ),
        e => e.into(),
    }
}

/// Connects a plane, checks the isolation of its role, and runs its
/// migrations in its schema.
pub async fn connect(url: &str, schema: Schema, max_connections: u32) -> PlaneResult<PgPool> {
    connect_with_timeout(url, schema, max_connections, STATEMENT_TIMEOUT_MS).await
}

/// As [`connect`], every statement of the pool cancelled by the database
/// after `statement_timeout_ms`. Migrations run on a connection of their
/// own without that limit (an index build on a large table takes longer).
pub async fn connect_with_timeout(url: &str, schema: Schema, max_connections: u32, statement_timeout_ms: u64) -> PlaneResult<PgPool> {
    let mut migrating = PgConnection::connect_with(&options(url, schema)?).await?;
    check_isolation(&mut migrating, schema).await?;
    let migrated = match schema {
        Schema::Guichet => sqlx::migrate!("./migrations/guichet").run(&mut migrating).await,
        Schema::Poste => sqlx::migrate!("./migrations/poste").run(&mut migrating).await,
        Schema::Vitrine => sqlx::migrate!("./migrations/vitrine").run(&mut migrating).await,
    };
    migrated.map_err(old_schema)?;
    migrating.close().await?;
    let timeout = statement_timeout_ms.max(1).to_string();
    let idle = statement_timeout_ms.max(STATEMENT_TIMEOUT_MS).to_string();
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        // A transaction whose end was lost on the way to the database keeps
        // its rows and locks until the connection is known to be dead (hours
        // with TCP keepalives): ended after a while.
        .connect_with(options(url, schema)?.options([
            ("statement_timeout", timeout.as_str()),
            ("idle_in_transaction_session_timeout", idle.as_str()),
        ]))
        .await?;
    Ok(pool)
}

/// The role must own its schema, be no superuser, and have no privilege
/// on the other planes' schemas.
pub async fn check_isolation(conn: &mut PgConnection, schema: Schema) -> PlaneResult<()> {
    let row = sqlx::query(
        "SELECT r.rolsuper, current_schema() AS here,
                (SELECT n.nspowner = r.oid FROM pg_namespace n WHERE n.nspname = $1) AS owner
         FROM pg_roles r WHERE r.rolname = current_user",
    )
    .bind(schema.name())
    .fetch_one(&mut *conn)
    .await?;
    if row.try_get::<bool, _>("rolsuper")? {
        return Err(PlaneError::State("database role is a superuser: give each plane its own role (D-11)"));
    }
    if row.try_get::<Option<String>, _>("here")?.as_deref() != Some(schema.name())
        || row.try_get::<Option<bool>, _>("owner")? != Some(true)
    {
        return Err(PlaneError::State("database role does not own its plane's schema (D-11)"));
    }
    for other in Schema::ALL.into_iter().filter(|s| *s != schema) {
        let reach: bool = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)
                AND (has_schema_privilege(current_user, $1, 'USAGE') OR has_schema_privilege(current_user, $1, 'CREATE'))
                AS reach",
        )
        .bind(other.name())
        .fetch_one(&mut *conn)
        .await?
        .try_get("reach")?;
        if reach {
            return Err(PlaneError::State("database role can reach another plane's schema (D-11)"));
        }
    }
    Ok(())
}

/// A plane role to provision.
pub struct RoleSpec<'a> {
    pub schema: Schema,
    pub role: &'a str,
    pub password: &'a str,
}

fn identifier(name: &str) -> PlaneResult<&str> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit();
    if ok {
        Ok(name)
    } else {
        Err(PlaneError::State("role or database name: lowercase letters, digits and _ only"))
    }
}

fn literal(text: &str) -> PlaneResult<String> {
    if text.contains('\0') {
        return Err(PlaneError::State("password contains NUL"));
    }
    Ok(format!("'{}'", text.replace('\'', "''")))
}

/// Statements that create the three schemas and roles in `database`, to
/// run as an administrator connected to that database (the same as
/// `deploy/production/postgres/init.sh`).
pub fn provision_sql(database: &str, roles: &[RoleSpec<'_>]) -> PlaneResult<Vec<String>> {
    let database = identifier(database)?;
    let mut out = vec![
        format!("REVOKE ALL ON DATABASE {database} FROM PUBLIC"),
        "REVOKE ALL ON SCHEMA public FROM PUBLIC".to_owned(),
    ];
    for spec in roles {
        let role = identifier(spec.role)?;
        let schema = spec.schema.name();
        out.push(format!(
            "CREATE ROLE {role} LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT",
            literal(spec.password)?
        ));
        out.push(format!("GRANT CONNECT ON DATABASE {database} TO {role}"));
        out.push(format!("CREATE SCHEMA {schema} AUTHORIZATION {role}"));
        out.push(format!("REVOKE ALL ON SCHEMA {schema} FROM PUBLIC"));
        out.push(format!("ALTER ROLE {role} SET search_path = {schema}"));
    }
    Ok(out)
}

/// Runs [`provision_sql`] on an administrator connection to `database`.
pub async fn provision(admin: &mut sqlx::PgConnection, database: &str, roles: &[RoleSpec<'_>]) -> PlaneResult<()> {
    for statement in provision_sql(database, roles)? {
        // Names are checked identifiers and the password a quoted literal.
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement)).execute(&mut *admin).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TODAY: u32 = 20_000;

    /// The day the purges go by when the clock says it is `day`.
    fn day(clock: &PurgeClock, day: u32) -> u32 {
        clock.day(u64::from(day) * DAY_MS)
    }

    /// The same clock after a restart.
    fn restarted(clock: &PurgeClock) -> PurgeClock {
        PurgeClock::decode(&clock.encode()).unwrap()
    }

    #[test]
    fn purges_follow_a_date_that_moves_by_a_day() {
        let clock = PurgeClock::last_run(TODAY);
        let noon = u64::from(TODAY) * DAY_MS + DAY_MS / 2;
        assert_eq!(clock.time(noon), noon, "to the millisecond");
        for d in TODAY..TODAY + 400 {
            assert_eq!(day(&clock, d), d);
        }
    }

    #[test]
    fn a_wrong_date_moves_the_purges_only_with_the_days_lived_through() {
        for jump in [2, 3, 7, 30, 365] {
            let clock = PurgeClock::last_run(TODAY);
            for lived in 0..DAYS_TO_TRUST {
                let went_by = day(&clock, TODAY + jump + lived);
                assert!((TODAY..=TODAY + lived).contains(&went_by), "jump {jump}, {lived} days later: {went_by}");
            }
            // Set right within the week: as if nothing had happened.
            assert_eq!(day(&clock, TODAY), TODAY);
            assert_eq!(day(&clock, TODAY + 1), TODAY + 1);
        }
        // A date set back deletes less, and the right one is known again.
        let clock = PurgeClock::last_run(TODAY);
        assert_eq!(day(&clock, 10), 10);
        assert_eq!(day(&clock, TODAY), TODAY);
    }

    /// Off for a month, then restarted every week, or also off for three
    /// days a week: the purges follow the date again.
    #[test]
    fn a_server_restarted_every_week_purges_again() {
        for (off, behind) in [(0, 0), (3, 10)] {
            let mut clock = PurgeClock::last_run(TODAY);
            let mut today = TODAY + 25;
            for week in 0..52 {
                clock = restarted(&clock);
                for _ in 0..7 {
                    let went_by = day(&clock, today);
                    assert!(week < 2 || today - went_by <= behind, "off {off} days a week, week {week}: {} days behind", today - went_by);
                    today += 1;
                }
                today += off;
            }
        }
        assert!(PurgeClock::decode(&[0; 4]).is_none());
    }

    /// A jump of more than 30 days is never followed alone, however
    /// long it lasts and however often the server restarts.
    #[test]
    fn a_long_jump_waits_for_the_operator() {
        for (jump, followed) in [(30, true), (31, false), (365, false)] {
            let mut clock = PurgeClock::last_run(TODAY);
            for lived in 0..100 {
                if lived % 10 == 0 {
                    clock = restarted(&clock);
                }
                let (today, went_by) = (TODAY + jump + lived, day(&clock, TODAY + jump + lived));
                if followed && lived >= DAYS_TO_TRUST {
                    assert_eq!(went_by, today);
                } else {
                    assert!((TODAY..=TODAY + lived).contains(&went_by), "jump {jump}, {lived} days later: {went_by}");
                }
            }
            // The running server reads what the command stored.
            let (today, stored) = (TODAY + jump + 100, restarted(&clock));
            stored.confirm(today);
            clock.hear(&stored, u64::from(today) * DAY_MS);
            assert_eq!(day(&clock, today), today, "confirmed");
            assert_eq!(day(&clock, today + 1), today + 1);
        }
        // An older word says nothing of another jump.
        let (clock, stored) = (PurgeClock::last_run(TODAY), PurgeClock::last_run(TODAY));
        day(&clock, TODAY + 90);
        clock.hear(&stored, u64::from(TODAY + 90) * DAY_MS);
        assert_eq!(day(&clock, TODAY + 90), TODAY);
    }

    #[test]
    fn the_log_says_once_a_day_what_the_purges_do() {
        let said = |clock: &PurgeClock, day: u32| clock.look(u64::from(day) * DAY_MS).1;
        let date = crate::channel_admin::date_of_day;
        let mut clock = PurgeClock::last_run(TODAY);
        assert_eq!(said(&clock, TODAY), None);
        for lived in 0..7 {
            let today = TODAY + 10 + lived;
            let warning = said(&clock, today).expect("a warning each day");
            assert!(warning.contains(&date(TODAY + 17)), "the date of the switch: {warning}");
            assert_eq!(said(&clock, today), None, "once a day");
            clock = restarted(&clock);
            assert!(said(&clock, today).is_some(), "and after a start");
        }
        assert!(said(&clock, TODAY + 17).unwrap().contains("follow the date again"));
        assert_eq!(said(&clock, TODAY + 18), None);
        for lived in 0..20 {
            let warning = said(&clock, TODAY + 100 + lived).unwrap();
            assert!(warning.contains("qxp confirm-date"), "{warning}");
        }
    }

    /// With the date set back, the keys of the days whose nonces are gone
    /// are replaced, once; nothing is after a start in 1970 set right.
    #[test]
    fn keys_of_forgotten_nonces_are_replaced_once() {
        let clock = PurgeClock::last_run(TODAY);
        let pass = |day: u32| {
            clock.time(u64::from(day) * DAY_MS);
            let days: Vec<u32> = clock.spent_and_forgotten(day, 2).collect();
            clock.keys_renewed(day + 2);
            days
        };
        for d in 0..=30 {
            assert!(pass(TODAY + d).is_empty());
        }
        assert!(pass(TODAY + 29).is_empty(), "the nonces are still there");
        assert_eq!(pass(TODAY), (TODAY - 1..=TODAY + 2).collect::<Vec<_>>());
        assert!(pass(TODAY).is_empty());
        let later: Vec<u32> = (1..40).flat_map(|d| pass(TODAY + d)).collect();
        assert_eq!(later, (TODAY + 3..=TODAY + 27).collect::<Vec<_>>());
        // Set back before any key was looked at under the later date.
        let clock = PurgeClock::last_run(TODAY);
        clock.keys_renewed(TODAY + 2);
        for d in (0..=30).chain([0]) {
            clock.time(u64::from(TODAY + d) * DAY_MS);
        }
        assert_eq!(clock.spent_and_forgotten(TODAY, 2), TODAY - 1..=TODAY + 2);
        for d in [10, 11, TODAY + 40] {
            assert_eq!(pass(d).iter().filter(|d| **d >= TODAY).count(), 0);
        }
    }

    #[test]
    fn provisioning_refuses_unsafe_names_and_quotes_passwords() {
        let roles = [RoleSpec { schema: Schema::Poste, role: "qxp_poste", password: "a'b" }];
        let sql = provision_sql("qxp", &roles).unwrap();
        assert!(sql.iter().any(|s| s.contains("PASSWORD 'a''b'")));
        assert!(sql.iter().any(|s| s == "CREATE SCHEMA poste AUTHORIZATION qxp_poste"));
        assert!(provision_sql("qxp; DROP", &roles).is_err());
        let bad = [RoleSpec { schema: Schema::Poste, role: "Robert\"", password: "x" }];
        assert!(provision_sql("qxp", &bad).is_err());
    }
}

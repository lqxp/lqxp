-- Guichet schema (identity plane, decision D-11: owned by the Guichet role
-- alone). Knows accounts; never sees what tokens are used for (blind
-- signatures) and holds no Poste data. Times are days or hours, never
-- milliseconds (reviews AN-23/AN-24, decision D-13).

-- Accounts. The login is never stored: `login_key` =
-- HMAC-SHA-256(pepper, skeleton(NFKC(lower(login)))) with the pepper in the
-- Guichet key directory, never in the database (confusable logins collide).
CREATE TABLE accounts (
    id           BIGSERIAL PRIMARY KEY,
    login_key    BYTEA   NOT NULL UNIQUE CHECK (length(login_key) = 32),
    -- OPAQUE password file (the password never reaches the server).
    registration BYTEA   NOT NULL,
    created_day  INTEGER NOT NULL,
    -- Decision D-25: accounts without a login for 180 days are deleted.
    -- Only the week of the last successful login is kept (weeks since
    -- Monday 1969-12-29, so a week is Monday..Sunday), never a day or a time.
    last_login_week INTEGER NOT NULL
);
CREATE INDEX accounts_last_login_week ON accounts (last_login_week);

-- Other OPAQUE records (kind 1: the recovery words, doc 22 §3.2).
CREATE TABLE opaque_records (
    account_id   BIGINT   NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    kind         SMALLINT NOT NULL CHECK (kind = 1),
    registration BYTEA    NOT NULL,
    created_day  INTEGER  NOT NULL,
    PRIMARY KEY (account_id, kind)
);

-- Device-bound sessions: ML-DSA-44 public key, proof of possession on
-- every new channel. Expiry as an hour number.
CREATE TABLE sessions (
    id           BYTEA  PRIMARY KEY CHECK (length(id) = 16),
    account_id   BIGINT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    public_key   BYTEA  NOT NULL,
    expires_hour BIGINT NOT NULL
);
CREATE INDEX sessions_account ON sessions (account_id);
-- The hourly purge of expired sessions reads this index.
CREATE INDEX sessions_expires_hour ON sessions (expires_hour);

-- Badges an account is entitled to (D-7), presented later as anonymous
-- badge grants (PRO-BADGE).
CREATE TABLE account_badges (
    account_id BIGINT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    badge      TEXT   NOT NULL CHECK (length(badge) BETWEEN 1 AND 32),
    PRIMARY KEY (account_id, badge)
);

-- Privacy Pass issuer keys, one per (context, day) and generation (reviews
-- B-1, C-3: an emergency rotation adds the next generation; the latest
-- published one is used). Secret keys are encrypted with the Guichet
-- storage key; a key is only used after its public part is in the log.
CREATE TABLE issuer_keys (
    context    SMALLINT NOT NULL,
    day        INTEGER  NOT NULL,
    generation SMALLINT NOT NULL DEFAULT 0,
    secret_enc BYTEA    NOT NULL,
    spki       BYTEA    NOT NULL,
    published  BOOLEAN  NOT NULL DEFAULT FALSE,
    PRIMARY KEY (context, day, generation)
);

-- Failed authentications per keyed hash of the login and hour.
CREATE TABLE auth_failures (
    login_key BYTEA   NOT NULL,
    hour      BIGINT  NOT NULL,
    failures  INTEGER NOT NULL,
    PRIMARY KEY (login_key, hour)
);

-- Review D-3: registrations per hour (all accounts together: the proof of
-- work difficulty grows with them, and a global budget caps them).
CREATE TABLE registrations (
    hour  BIGINT  PRIMARY KEY,
    count INTEGER NOT NULL
);

-- Check value of the login pepper: a Guichet started with another pepper
-- would silently lose every account, so it refuses to start.
CREATE TABLE guichet_meta (
    name  TEXT  PRIMARY KEY,
    value BYTEA NOT NULL
);

-- Issuer keys of anonymous badges, one per (badge, month), months counted
-- from January 1970 (PRO-BADGE, reviews C-4 and B-1). As for token keys,
-- a key is used only once its public part is in the log, and the secret
-- key is encrypted with the Guichet storage key. No account column: which
-- account asked for a proof is never stored.
CREATE TABLE badge_keys (
    badge      TEXT     NOT NULL CHECK (length(badge) BETWEEN 1 AND 32),
    month      INTEGER  NOT NULL,
    secret_enc BYTEA    NOT NULL,
    spki       BYTEA    NOT NULL,
    published  BOOLEAN  NOT NULL DEFAULT FALSE,
    PRIMARY KEY (badge, month)
);

-- Server administration (handoff/plan/ADMIN.md). No table here has an
-- account column, and no row names a user.

-- One row: how new accounts may register (0 open, 1 invite only, 2 closed).
CREATE TABLE settings (
    id           BOOLEAN  PRIMARY KEY DEFAULT TRUE CHECK (id),
    registration SMALLINT NOT NULL DEFAULT 0 CHECK (registration IN (0, 1, 2))
);
INSERT INTO settings (id) VALUES (TRUE);

-- Single-use registration invites: SHA-256 of the token only. A row is
-- removed when its invite is spent, in its own statement, never in the
-- transaction that writes the account.
CREATE TABLE invites (
    hash        BYTEA   PRIMARY KEY CHECK (length(hash) = 32),
    expires_day INTEGER NOT NULL
);

-- Server badges (at most 16, checked by the server). Kind 1 is trust,
-- kind 2 expression; a paid badge is never a trust badge.
CREATE TABLE badge_catalog (
    badge TEXT     PRIMARY KEY CHECK (badge ~ '^[a-z0-9_-]{1,32}$'),
    kind  SMALLINT NOT NULL CHECK (kind IN (1, 2)),
    paid  BOOLEAN  NOT NULL DEFAULT FALSE,
    CHECK (NOT paid OR kind = 2)
);

-- Append-only log of admin actions, hash-chained and signed by the
-- server audit key. Times are hours.
CREATE TABLE admin_audit (
    position  BIGINT PRIMARY KEY CHECK (position >= 0),
    hour      BIGINT NOT NULL,
    operator  BYTEA  NOT NULL CHECK (length(operator) = 32),
    action    TEXT   NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
    detail    TEXT   NOT NULL CHECK (length(detail) <= 4096),
    prev      BYTEA  NOT NULL CHECK (length(prev) = 32),
    signature BYTEA  NOT NULL
);

CREATE FUNCTION admin_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'admin_audit is append-only';
END
$$;
CREATE TRIGGER admin_audit_append_only BEFORE UPDATE OR DELETE ON admin_audit
    FOR EACH ROW EXECUTE FUNCTION admin_audit_append_only();

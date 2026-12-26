-- Poste schema (anonymous plane, decision D-11: owned by the Poste role
-- alone, which cannot read the Guichet schema). No account, IP address,
-- session or precise time is ever stored here: only what the public feed
-- and objects need, with days or hours (decisions D-13, D-20: 7 days of
-- feed at most).

CREATE TABLE feed_epochs (
    epoch     BIGINT PRIMARY KEY,
    first_seq BIGINT NOT NULL
);

CREATE TABLE feed_items (
    seq         BIGINT  PRIMARY KEY,
    epoch       BIGINT  NOT NULL REFERENCES feed_epochs (epoch),
    label       BYTEA   NOT NULL CHECK (length(label) = 32),
    envelope    BYTEA   NOT NULL CHECK (length(envelope) = 4096),
    -- Day only (retention); the feed itself orders items.
    created_day INTEGER NOT NULL
);
CREATE INDEX feed_items_epoch_seq ON feed_items (epoch, seq);
-- Delivery by label (decision D-35): a feed connection receives only the
-- items of the labels it watches; catching up reads them by label.
CREATE INDEX feed_items_label_seq ON feed_items (label, seq);
-- Retention purges delete by day or hour in bounded batches, each resuming
-- after the last key deleted (here and for the indexes below).
CREATE INDEX feed_items_created_day_seq ON feed_items (created_day, seq);

-- Signed checkpoints per (epoch, tree size). The signed time is inside the
-- body (protocol); the column keeps the day only, for retention.
CREATE TABLE checkpoints (
    epoch     BIGINT  NOT NULL,
    tree_size BIGINT  NOT NULL,
    first_seq BIGINT  NOT NULL,
    root      BYTEA   NOT NULL CHECK (length(root) = 32),
    day       INTEGER NOT NULL,
    body      BYTEA   NOT NULL,
    -- Witness cosignatures of the head (concatenated FEED_COSIGNATURE
    -- bodies): those of the anchors the witnesses cosign, sent to the feed
    -- connections, and of the final checkpoints, sent with a window of
    -- finals. Public like the checkpoint, and purged with it.
    cosignatures BYTEA,
    PRIMARY KEY (epoch, tree_size)
);
CREATE INDEX checkpoints_day_epoch ON checkpoints (day, epoch);

-- ADR-6 idempotency: deposit id -> digest of its content and assigned seq,
-- kept 49 hours (hour numbers).
CREATE TABLE deposits (
    id           BYTEA  PRIMARY KEY CHECK (length(id) = 16),
    digest       BYTEA  NOT NULL CHECK (length(digest) = 32),
    seq          BIGINT NOT NULL,
    created_hour BIGINT NOT NULL
);
CREATE INDEX deposits_created_hour_id ON deposits (created_hour, id);

-- Review D-4: ONE registry of spent tokens for every operation, kept while
-- the token would be valid (its day and the next).
CREATE TABLE spent_tokens (
    nonce BYTEA   PRIMARY KEY CHECK (length(nonce) = 32),
    day   INTEGER NOT NULL
);
CREATE INDEX spent_tokens_day_nonce ON spent_tokens (day, nonce);

CREATE TABLE generation_ids (
    id           BYTEA  PRIMARY KEY CHECK (length(id) = 32),
    created_hour BIGINT NOT NULL
);
CREATE INDEX generation_ids_created_hour_id ON generation_ids (created_hour, id);

-- Write-once objects (review F-7) with separate read and delete
-- capabilities (review D-5); only hashes of capabilities are stored.
-- Erased at the last allowed read or at expiry (D-20: 7 days at most).
CREATE TABLE objects (
    id              BYTEA    PRIMARY KEY CHECK (length(id) = 32),
    class           SMALLINT NOT NULL,
    content         BYTEA    NOT NULL,
    read_cap_hash   BYTEA    NOT NULL CHECK (length(read_cap_hash) = 32),
    delete_cap_hash BYTEA    NOT NULL CHECK (length(delete_cap_hash) = 32),
    reads_left      INTEGER  NOT NULL CHECK (reads_left >= 0),
    expires_hour    BIGINT   NOT NULL,
    -- Short-lived objects (decision D-15: invite codes valid 10 minutes,
    -- read once). `OBJECT_PUT` with ttl 0 asks for one; its expiry is a
    -- minute number (rounded up), checked on every read and purged every
    -- minute. Ordinary objects keep it NULL and their hour expiry.
    expires_minute  BIGINT
);
CREATE INDEX objects_expiry ON objects (expires_hour);
CREATE INDEX objects_expires_minute ON objects (expires_minute) WHERE expires_minute IS NOT NULL;

-- Account backups (decision D-16): anonymous slots named by an id derived
-- from the recovery words, deposited with anonymous tokens; nothing links
-- a slot to an account. One committed version per slot; chunks of a
-- version being written wait in `backup_parts` until all have arrived.
CREATE TABLE backups (
    id             BYTEA    PRIMARY KEY CHECK (length(id) = 32),
    write_cap_hash BYTEA    NOT NULL CHECK (length(write_cap_hash) = 32),
    -- 0 until the first version is complete.
    version        BIGINT   NOT NULL,
    parts          SMALLINT NOT NULL,
    -- Day of the last commit (day number): slots not rewritten for the
    -- inactivity period are deleted, like accounts (D-25).
    updated_day    INTEGER  NOT NULL
);
CREATE INDEX backups_updated_day ON backups (updated_day);

CREATE TABLE backup_parts (
    id       BYTEA    NOT NULL REFERENCES backups (id) ON DELETE CASCADE,
    version  BIGINT   NOT NULL,
    parts    SMALLINT NOT NULL,
    idx      SMALLINT NOT NULL,
    content  BYTEA    NOT NULL,
    PRIMARY KEY (id, version, idx)
);

-- The default public channel (decision D-46): an append-only log of signed
-- entries cut into leaves, the Poste's signed heads over them and the
-- witness cosignatures of each head. Everything here is public; nothing
-- about readers, connections or tokens is stored.
CREATE TABLE channel_leaves (
    idx  BIGINT PRIMARY KEY CHECK (idx >= 0),
    leaf BYTEA  NOT NULL CHECK (length(leaf) BETWEEN 6 AND 4096)
);

CREATE TABLE channel_heads (
    tree_size  BIGINT PRIMARY KEY CHECK (tree_size > 0),
    checkpoint BYTEA  NOT NULL CHECK (length(checkpoint) = 3422)
);

CREATE TABLE channel_cosignatures (
    tree_size   BIGINT NOT NULL REFERENCES channel_heads (tree_size),
    witness     BYTEA  NOT NULL CHECK (length(witness) = 32),
    cosignature BYTEA  NOT NULL CHECK (length(cosignature) = 3350),
    PRIMARY KEY (tree_size, witness)
);

-- The latest anchor of the feed (a checkpoint signed at a multiple of the
-- anchor period, sent to every feed connection), so a restarted Poste
-- still opens every new connection with it. It is public: one row, no
-- link to any account or connection. A heartbeat of the same size
-- overwrites its row in `checkpoints`, hence its own table.
CREATE TABLE feed_anchor (
    only_row BOOLEAN PRIMARY KEY DEFAULT true CHECK (only_row),
    epoch    BIGINT  NOT NULL,
    body     BYTEA   NOT NULL
);

-- Reports: content a user chose to forward, paid with an anonymous
-- deposit token. No column names the reporter. Times are hours; rows go
-- after the configured retention (handoff/plan/ADMIN.md section 7).
CREATE TABLE reports (
    id       BIGSERIAL PRIMARY KEY,
    hour     BIGINT    NOT NULL,
    category SMALLINT  NOT NULL CHECK (category BETWEEN 1 AND 4),
    content  BYTEA     NOT NULL CHECK (length(content) BETWEEN 1 AND 4096),
    -- 0 open, 1 assigned, 2 resolved.
    state    SMALLINT  NOT NULL DEFAULT 0 CHECK (state IN (0, 1, 2)),
    assignee BYTEA     CHECK (assignee IS NULL OR length(assignee) = 32)
);
CREATE INDEX reports_hour ON reports (hour);

-- The retention purge deletes millions of rows at once from these tables.
-- With the default scale factor (a fifth of the table dead), autovacuum
-- waited long enough that the next purge's first batch walked every dead
-- index entry: 466 s for spent_tokens at 10x data (explain/capacity.md).
-- They are vacuumed after 1 % dead rows (plus 10 000) and analyzed
-- after 2 %.
ALTER TABLE spent_tokens SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_vacuum_threshold = 10000, autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE deposits SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_vacuum_threshold = 10000, autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE generation_ids SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_vacuum_threshold = 10000, autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE feed_items SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_vacuum_threshold = 10000, autovacuum_analyze_scale_factor = 0.02);
ALTER TABLE objects SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_vacuum_threshold = 10000, autovacuum_analyze_scale_factor = 0.02);

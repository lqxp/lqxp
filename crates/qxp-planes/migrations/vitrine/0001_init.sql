-- Vitrine schema (public transparency log, doc 10, review B-1; decision
-- D-11: owned by the Vitrine role alone). Everything here is public; the
-- times are the signed times of heads and cosignatures (protocol).

CREATE TABLE log_entries (
    idx              BIGINT   PRIMARY KEY,
    entry            BYTEA    NOT NULL UNIQUE,
    -- Exactly one issuer key per (context, day, generation): enforced
    -- here; generations follow each other without gaps (checked by the
    -- Vitrine when publishing, and by every client reading the log).
    token_context    SMALLINT,
    token_day        INTEGER,
    token_generation SMALLINT,
    -- Account backup versions in the log. The entry names a log id derived
    -- from the recovery words, never an account, slot or session; its
    -- signature is kept here (only its digest is in the entry) to be served
    -- with the inclusion proof. Versions of one log id only grow.
    backup_log_id    BYTEA    CHECK (length(backup_log_id) = 32),
    backup_version   BIGINT,
    backup_signature BYTEA,
    CONSTRAINT log_entries_token_key_unique UNIQUE (token_context, token_day, token_generation)
);
CREATE UNIQUE INDEX log_entries_backup_version ON log_entries (backup_log_id, backup_version)
    WHERE backup_log_id IS NOT NULL;

CREATE TABLE log_heads (
    tree_size BIGINT PRIMARY KEY,
    root      BYTEA  NOT NULL CHECK (length(root) = 32),
    time_ms   BIGINT NOT NULL,
    signature BYTEA  NOT NULL
);

-- Review B-4: cosignatures of signed heads by independent witnesses (their
-- ML-DSA-65 key, the time on their clock, their signature).
CREATE TABLE cosignatures (
    witness_key BYTEA  NOT NULL,
    tree_size   BIGINT NOT NULL REFERENCES log_heads (tree_size),
    time_ms     BIGINT NOT NULL,
    signature   BYTEA  NOT NULL,
    PRIMARY KEY (witness_key, tree_size)
);
CREATE INDEX cosignatures_size ON cosignatures (tree_size);

-- Decision D-55(d): witness cosignatures of the Poste's feed checkpoints,
-- served to clients that trust a checkpoint only once enough witnesses
-- cosigned it. Public data, nothing about any user: the witness key, the
-- checkpoint it covers, the time on the witness's clock (signed) and the
-- day of that time for the retention purge.
CREATE TABLE feed_cosignatures (
    feed_id     INTEGER NOT NULL,
    epoch       BIGINT  NOT NULL,
    tree_size   BIGINT  NOT NULL,
    witness_key BYTEA   NOT NULL,
    time_ms     BIGINT  NOT NULL,
    signature   BYTEA   NOT NULL,
    day         INTEGER NOT NULL,
    PRIMARY KEY (feed_id, epoch, tree_size, witness_key)
);
CREATE INDEX feed_cosignatures_day ON feed_cosignatures (day);

-- Key-transparency map: one commitment per label, set once. The label is a
-- keyed hash only the two contacts of a conversation can compute. `epoch`
-- is null until a map root covering the entry is in the log.
CREATE TABLE kt_entries (
    label BYTEA PRIMARY KEY CHECK (length(label) = 32),
    commitment BYTEA NOT NULL CHECK (length(commitment) = 32),
    epoch BIGINT CHECK (epoch > 0)
);
CREATE INDEX kt_entries_epoch ON kt_entries (epoch);

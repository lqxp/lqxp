-- Signed logs, many per Poste (G19 user-created public channels, D-46
-- format; the default channel too). A log is
-- named by the hash of its root public key. Everything here is public:
-- the root key, the leaves, the Poste's signed heads and the witness
-- cosignatures. No column names an account, a session, a token or a
-- connection, and no time is stored: who created a log, who appends to
-- it and who reads it leave nothing here (the tokens that pay for it
-- go to `spent_tokens` alone, as for deposits).

CREATE TABLE logs (
    id         BYTEA    PRIMARY KEY CHECK (length(id) = 32),
    -- Copied from the root-signed genesis: the log is named in the
    -- public list of channels. Anyone can check it against leaf 0.
    listed     BOOLEAN  NOT NULL,
    -- SLH-DSA-SHA2-128s public key: `id` is its hash.
    root       BYTEA    NOT NULL CHECK (length(root) = 32),
    -- Inclusion proof of the last leaf under the current head (32-byte
    -- hashes): a witness checks with it that the head ends on an entry
    -- boundary, also when the head of a log nobody has open is signed
    -- again.
    last_proof BYTEA    NOT NULL DEFAULT '' CHECK (length(last_proof) % 32 = 0)
);

CREATE TABLE log_leaves (
    log  BYTEA  NOT NULL REFERENCES logs (id),
    idx  BIGINT NOT NULL CHECK (idx >= 0),
    leaf BYTEA  NOT NULL CHECK (length(leaf) BETWEEN 6 AND 4096),
    PRIMARY KEY (log, idx)
);

CREATE TABLE log_heads (
    log        BYTEA  NOT NULL REFERENCES logs (id),
    tree_size  BIGINT NOT NULL CHECK (tree_size > 0),
    checkpoint BYTEA  NOT NULL CHECK (length(checkpoint) = 3422),
    PRIMARY KEY (log, tree_size)
);

CREATE TABLE log_cosignatures (
    log         BYTEA  NOT NULL,
    tree_size   BIGINT NOT NULL,
    witness     BYTEA  NOT NULL CHECK (length(witness) = 32),
    cosignature BYTEA  NOT NULL CHECK (length(cosignature) = 3350),
    PRIMARY KEY (log, tree_size, witness),
    FOREIGN KEY (log, tree_size) REFERENCES log_heads (log, tree_size)
);

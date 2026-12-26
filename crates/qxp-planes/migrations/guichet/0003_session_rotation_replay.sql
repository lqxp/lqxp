-- D-255 (M2): a rotation whose SESSION_REPLY was lost on the wire is sent
-- again with the same old session id and the same new public key. The
-- Guichet then answers the reply of the rotation it already applied
-- instead of refusing the old key, so a device is not logged out by a lost
-- packet. Only the last rotation of a session is remembered, and a replay
-- is accepted for seven days: previous_public is what the old signature is
-- verified against, and the new signature still has to verify too, which
-- keeps a former holder of the old seed out. Additive only (D-13).
ALTER TABLE sessions
    ADD COLUMN previous_id     BYTEA,
    ADD COLUMN previous_public BYTEA,
    ADD COLUMN rotated_hour    BIGINT;
-- A replay looks the session up by the id it had before its last rotation.
CREATE INDEX sessions_previous_id ON sessions (previous_id);

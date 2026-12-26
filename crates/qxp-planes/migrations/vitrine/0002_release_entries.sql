-- Release log entries (kinds 11/12) are about 8 KiB, longer than a btree
-- key can hold. Keep uniqueness on a SHA-256 digest of the entry instead
-- of on the entry itself; the application already checks before insert.
-- The old constraint is replaced, no data or column is removed.
ALTER TABLE log_entries DROP CONSTRAINT IF EXISTS log_entries_entry_key;
CREATE UNIQUE INDEX log_entries_entry_sha256_key ON log_entries (sha256(entry));

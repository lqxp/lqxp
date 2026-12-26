-- How many times the recovery words were set: a change names the words it
-- replaces, so a late request never overwrites newer ones. Additive only
-- (D-13).
ALTER TABLE opaque_records ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

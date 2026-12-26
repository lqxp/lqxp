-- D-220. An account holds only a catalogue badge, and taking a badge out
-- of the catalogue takes it from every account.
ALTER TABLE account_badges
    ADD CONSTRAINT account_badges_badge_in_catalog
    FOREIGN KEY (badge) REFERENCES badge_catalog (badge) ON DELETE CASCADE;

-- Nonces of accepted admin requests until their expiry (at most 5 minutes
-- ahead), so a signed request cannot be replayed after a restart either.
-- Random bytes and a time: nothing about an account (named apart from
-- token nonces, which the Guichet never keeps).
CREATE TABLE admin_nonces (
    request_nonce BYTEA  PRIMARY KEY CHECK (length(request_nonce) = 16),
    expiry_ms     BIGINT NOT NULL
);

-- The `pc` build logs in with its account's username and password, straight
-- through and with no key and no link code -- see docs/identity.md. So a `pc`
-- row in `identity` has no Ed25519 key to bind, and `public_key` stops being
-- NOT NULL. SQLite cannot drop a column constraint in place, so the table is
-- rebuilt: created under a temporary name, filled from the old table, and the
-- old one dropped and the new one renamed into its place. `play_stats` and
-- `link_code` reference this table by name rather than by row, so they are
-- untouched by the swap.
CREATE TABLE identity_new (
    platform      TEXT    NOT NULL,
    platform_id   TEXT    NOT NULL,
    public_key    BLOB,
    platform_name TEXT,
    account_id    INTEGER REFERENCES account(id) ON DELETE SET NULL,
    claimed_at    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    PRIMARY KEY (platform, platform_id)
);

INSERT INTO identity_new
    (platform, platform_id, public_key, platform_name, account_id, claimed_at, last_seen)
SELECT platform, platform_id, public_key, platform_name, account_id, claimed_at, last_seen
FROM identity;

DROP TABLE identity;
ALTER TABLE identity_new RENAME TO identity;

CREATE INDEX IF NOT EXISTS identity_by_account ON identity(account_id);

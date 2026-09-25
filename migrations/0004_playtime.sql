-- Playtime, and the consoles an account has played it on.
--
-- `play_stats.seconds_online` already exists and is the per-console counter;
-- nothing wrote it until now. This table is the *per-account* half, and the
-- reason it is a table rather than a join is that it has to outlive the link:
-- `identity.account_id` says where a console is today, and unlinking clears it,
-- but "consoles this player has ever played on" is a fact about the past that a
-- later unlink does not undo.
--
-- The trade is named rather than hidden: unlinking a console stops it playing
-- under the account, and does not erase the hours it already played there. A
-- row is written when a console is linked and updated whenever the server
-- credits playtime.
CREATE TABLE IF NOT EXISTS account_console (
    account_id   INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    platform     TEXT    NOT NULL,
    platform_id  TEXT    NOT NULL,
    first_played INTEGER NOT NULL,
    last_played  INTEGER NOT NULL,
    -- Credited by the server from its own clock; see `add_playtime`. Never a
    -- number a console reported about itself.
    seconds      INTEGER NOT NULL DEFAULT 0,
    -- No foreign key to `identity`: that table's rows are keyed by console and
    -- an ON DELETE CASCADE from one would be exactly the erasure this table
    -- exists to avoid.
    PRIMARY KEY (account_id, platform, platform_id)
);

-- Grouping every console's seconds by namespace is what the front page's
-- per-platform breakdown reads.
CREATE INDEX IF NOT EXISTS play_stats_by_platform ON play_stats(platform);

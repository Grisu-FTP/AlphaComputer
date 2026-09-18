-- AlphaComputer schema.
--
-- Two tables carry identity and they are deliberately separate: an `identity`
-- is a console, created for you the first time you connect; an `account` is
-- something you make on the website, and several consoles may point at one.
-- A player who never visits the website has identities and no account, which
-- works completely.

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS account (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Folded to lowercase. This is the uniqueness key; `handle` is decoration.
    handle_folded TEXT    NOT NULL UNIQUE,
    handle        TEXT    NOT NULL,
    display_name  TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    -- An admin flag, set by hand. There is no way to grant it from the website.
    is_admin      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS identity (
    -- `3ds`, `wiiu`, `pc`. The namespace is half the primary key, which is what
    -- stops the same friend code on two platforms being one player.
    platform      TEXT    NOT NULL,
    platform_id   TEXT    NOT NULL,
    -- 32 raw bytes, bound on first claim and never rebound automatically.
    public_key    BLOB    NOT NULL,
    -- The friend list's screen name, refreshed on each login. The display name
    -- when no account is linked.
    platform_name TEXT,
    account_id    INTEGER REFERENCES account(id) ON DELETE SET NULL,
    claimed_at    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    PRIMARY KEY (platform, platform_id)
);

CREATE INDEX IF NOT EXISTS identity_by_account ON identity(account_id);

-- A short code shown on a console and typed into the website. This is the only
-- way in: there are no passwords, because the console is the credential.
CREATE TABLE IF NOT EXISTS link_code (
    code        TEXT    PRIMARY KEY,
    platform    TEXT    NOT NULL,
    platform_id TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER,
    FOREIGN KEY (platform, platform_id) REFERENCES identity(platform, platform_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS link_code_expiry ON link_code(expires_at);

CREATE TABLE IF NOT EXISTS web_session (
    token      TEXT    PRIMARY KEY,
    account_id INTEGER REFERENCES account(id) ON DELETE CASCADE,
    -- A console may be logged in before it has an account, to create one.
    platform    TEXT   NOT NULL,
    platform_id TEXT   NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS web_session_expiry ON web_session(expires_at);

-- Friends are between accounts where both sides have one, and between
-- identities otherwise. Storing the pair ordered means one row per friendship.
CREATE TABLE IF NOT EXISTS friendship (
    low_platform   TEXT    NOT NULL,
    low_id         TEXT    NOT NULL,
    high_platform  TEXT    NOT NULL,
    high_id        TEXT    NOT NULL,
    created_at     INTEGER NOT NULL,
    PRIMARY KEY (low_platform, low_id, high_platform, high_id)
);

-- Aggregate play statistics, for the website. Counters only: AlphaComputer
-- never sees a world, so there is nothing here about one.
CREATE TABLE IF NOT EXISTS play_stats (
    platform       TEXT    NOT NULL,
    platform_id    TEXT    NOT NULL,
    sessions_hosted INTEGER NOT NULL DEFAULT 0,
    sessions_joined INTEGER NOT NULL DEFAULT 0,
    -- How connections were actually made, which is the number that says whether
    -- the punch strategy is working.
    direct_links    INTEGER NOT NULL DEFAULT 0,
    relayed_links   INTEGER NOT NULL DEFAULT 0,
    seconds_online  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (platform, platform_id),
    FOREIGN KEY (platform, platform_id) REFERENCES identity(platform, platform_id) ON DELETE CASCADE
);

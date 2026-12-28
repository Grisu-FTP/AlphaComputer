-- What is stored for a browser session is a hash of its cookie now, so that a
-- copy of this file signs nobody in. SQLite cannot hash the ones that are here,
-- so they end, and every browser signs in once more.
DELETE FROM web_session;
ALTER TABLE web_session RENAME COLUMN token TO token_hash;

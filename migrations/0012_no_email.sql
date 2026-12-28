-- Addresses were collected for a password recovery that was never built. What
-- is not stored cannot leak, so they go; `db::migrate` then rewrites the file,
-- because dropping a column leaves its old bytes in the free space.
DROP INDEX IF EXISTS account_email;
ALTER TABLE account DROP COLUMN email;

-- A `pc` identity has no key: its account's password is checked on every login.
-- Until now `Hello` would still stake one for it, and a key left on the row was
-- a login to that account which outlived every password change. Migration 5
-- also kept the keys of `pc` rows older than password logins. None is wanted.
UPDATE identity SET public_key = NULL WHERE platform = 'pc';

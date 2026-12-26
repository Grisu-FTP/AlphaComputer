-- The key a password is encrypted to on its way here (docs/identity.md, "The
-- encrypted login"). Desktop builds remember its public half, so it has to be the
-- same one after a restart. Made by the server the first time it starts.
CREATE TABLE server_secret (
    name  TEXT PRIMARY KEY,
    value BLOB NOT NULL
);

-- What a host files a guest's save under (docs/identity.md, "Save ids").
--
-- **Random, and never derived from the identity.** A `3ds:` identity is a
-- friend code, and anybody who knows one can take that identity -- so a host is
-- never shown one, nor a hash of one: there are only 2^32 principal IDs to try.
-- `randomblob` is evaluated once per row, so every row gets its own.
ALTER TABLE identity ADD COLUMN save_id BLOB;
ALTER TABLE account ADD COLUMN save_id BLOB;

UPDATE identity SET save_id = randomblob(16);
UPDATE account SET save_id = randomblob(16);

CREATE UNIQUE INDEX identity_save_id ON identity(save_id);
CREATE UNIQUE INDEX account_save_id ON account(save_id);

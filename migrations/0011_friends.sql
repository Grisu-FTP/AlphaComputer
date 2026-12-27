-- Friends are between accounts. The table from version 1 was between consoles,
-- and nothing ever read or wrote it: an identity can be taken by whoever knows
-- its friend code (docs/identity.md), and somebody's friends would go with it.
DROP TABLE IF EXISTS friendship;

-- One row per friendship, the lower account first.
CREATE TABLE friend (
    low   INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    high  INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    since INTEGER NOT NULL,
    PRIMARY KEY (low, high),
    CHECK (low < high)
) WITHOUT ROWID;

CREATE INDEX friend_by_high ON friend(high);

-- Asked and not answered. Declining one deletes it.
CREATE TABLE friend_request (
    sender   INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    receiver INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    sent_at  INTEGER NOT NULL,
    PRIMARY KEY (sender, receiver),
    CHECK (sender <> receiver)
) WITHOUT ROWID;

CREATE INDEX friend_request_by_receiver ON friend_request(receiver);

-- Players are looked up by display name as well as by username.
CREATE INDEX account_by_display_name ON account(display_name COLLATE NOCASE);

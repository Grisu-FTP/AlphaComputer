-- Completed downloads of a world this console shared on the transfer port.
-- Counted by the server when it sends the last byte, so it is not forgeable the
-- way a console's own report would be -- but a console downloading its own
-- world a hundred times still counts a hundred.
ALTER TABLE play_stats ADD COLUMN worlds_sent INTEGER NOT NULL DEFAULT 0;

-- Hours per console *and* port, so a profile can open a console and show what
-- each build played on it. It replaces `port_playtime` (migration 6), which
-- was per port only: the front page now sums this table, so the front page
-- and a profile cannot disagree about where an hour was played.
CREATE TABLE identity_port_playtime (
    platform    TEXT    NOT NULL,
    platform_id TEXT    NOT NULL,
    port        TEXT    NOT NULL,
    -- Credited by the server from its own clock; see `add_playtime`.
    seconds     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (platform, platform_id, port),
    FOREIGN KEY (platform, platform_id) REFERENCES identity(platform, platform_id) ON DELETE CASCADE
);

-- Seeded from each console's own total, under the port it last logged in
-- with. **Each build runs on one console only** -- AlphaSwitch crashes on a
-- Switch 2 and AlphaSwitch² does not run on a Switch 1 -- so a console's port
-- is the port of all its hours, including those from before protocol 6, which
-- migration 6 could only file under the namespace's first port. That corrects
-- a Switch 2's earlier hours from AlphaSwitch to AlphaSwitch². A console that
-- has not logged in since migration 6 has no `last_port` and keeps the first
-- port, as `Platform::default_port` says.
INSERT INTO identity_port_playtime (platform, platform_id, port, seconds)
SELECT s.platform,
       s.platform_id,
       COALESCE(i.last_port,
                CASE s.platform
                    WHEN '3ds'    THEN '3dalpha'
                    WHEN 'wiiu'   THEN 'alphau'
                    WHEN 'pc'     THEN 'alphax64'
                    WHEN 'switch' THEN 'alphaswitch'
                    WHEN 'other'  THEN 'other'
                END),
       s.seconds_online
FROM play_stats s
JOIN identity i ON i.platform = s.platform AND i.platform_id = s.platform_id
WHERE s.platform IN ('3ds', 'wiiu', 'pc', 'switch', 'other');

DROP TABLE port_playtime;

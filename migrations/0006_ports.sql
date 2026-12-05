-- Ports: which build a console logged in with, now that one namespace has
-- more than one (`switch:` is AlphaSwitch on a Switch, AlphaSwitch² on a
-- Switch 2). See src/identity/port.rs.
--
-- The port a console last logged in with. A label on the identity, refreshed
-- every login; NULL for a row nobody has logged into since this migration.
ALTER TABLE identity ADD COLUMN last_port TEXT;

-- Server-wide seconds per console and port, for the front page. **Keyed by
-- both**, because `other` is a port on every console: an unlisted build on a
-- Switch is not the same row as one on a 3DS.
--
-- A separate counter rather than a split of `play_stats.seconds_online`: that
-- one is per identity, and one identity may play on two ports.
CREATE TABLE port_playtime (
    platform TEXT    NOT NULL,
    port     TEXT    NOT NULL,
    seconds  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (platform, port)
);

-- **Every second played before this migration was on its console's only
-- port**, because each console had one until protocol 6, so it is filed there
-- rather than lost from the table. (An AlphaSwitch² build that predates
-- protocol 6 logged in indistinguishably from AlphaSwitch; its hours land on
-- AlphaSwitch, which is the one approximation this makes.) The mapping is
-- `Platform::default_port`; a namespace this server no longer knows maps to
-- nothing and is skipped, as `playtime_by_platform` skips it.
INSERT INTO port_playtime (platform, port, seconds)
SELECT platform,
       CASE platform
           WHEN '3ds'    THEN '3dalpha'
           WHEN 'wiiu'   THEN 'alphau'
           WHEN 'pc'     THEN 'alphax64'
           WHEN 'switch' THEN 'alphaswitch'
           WHEN 'other'  THEN 'other'
       END,
       COALESCE(SUM(seconds_online), 0)
FROM play_stats
WHERE platform IN ('3ds', 'wiiu', 'pc', 'switch', 'other')
GROUP BY platform;

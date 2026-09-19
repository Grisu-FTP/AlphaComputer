-- The display name cap went from 32 characters to 24, for the bottom screen.
-- New names are cut by `clean_display_name`; this cuts the ones already stored,
-- the same way. `substr` counts characters on TEXT, as `chars()` does, and the
-- rtrim matches the trim a cut name would have had if it were typed today.
UPDATE account
   SET display_name = rtrim(substr(display_name, 1, 24))
 WHERE length(display_name) > 24;

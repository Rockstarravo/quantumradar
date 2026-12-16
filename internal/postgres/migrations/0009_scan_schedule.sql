-- Zero retains the existing half-freshness rule for pre-upgrade scopes.
ALTER TABLE expected_scope
    ADD COLUMN scan_hours integer NOT NULL DEFAULT 0 CHECK (scan_hours IN (0, 1, 6, 12, 24)),
    ADD COLUMN daily_utc text NOT NULL DEFAULT '',
    ADD COLUMN requested_at timestamptz,
    ADD CONSTRAINT daily_time CHECK (daily_utc = '' OR
        (scan_hours = 24 AND daily_utc ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$')),
    ADD CONSTRAINT scan_grace CHECK (scan_hours = 0 OR freshness_hours = scan_hours + (scan_hours + 3) / 4);

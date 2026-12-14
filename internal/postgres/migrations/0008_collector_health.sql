-- What each collector last said is stuck on its host (item 17): scans
-- waiting to be sent, when the oldest was saved, and why its last run could
-- not deliver. NULL means the last heartbeat came from a collector too old
-- to say. Counts, times and fixed codes only: never a path or server text.
ALTER TABLE collector
    ADD COLUMN scans_waiting     integer CHECK (scans_waiting BETWEEN 0 AND 1000000),
    ADD COLUMN oldest_waiting_at timestamptz CHECK (oldest_waiting_at IS NULL OR scans_waiting > 0),
    ADD COLUMN last_error        text CHECK (last_error IN ('rejected', 'server_untrusted', 'server_refused',
                                                            'unavailable', 'stopped', 'spool_full', 'failed'));

-- Scans a host removed unsent, one row per heartbeat that reported some,
-- with the count by reason for the reasons it listed (at most 20 a
-- heartbeat; the rest are counted without one). Rows older than the
-- seven days a drop is shown for are removed as new ones arrive.
CREATE TABLE collector_drop (
    collector_id uuid NOT NULL REFERENCES collector (id),
    reported_at  timestamptz NOT NULL,
    dropped      integer NOT NULL CHECK (dropped BETWEEN 1 AND 1000000),
    expired      integer NOT NULL CHECK (expired >= 0),
    damaged      integer NOT NULL CHECK (damaged >= 0),
    refused      integer NOT NULL CHECK (refused >= 0),
    CHECK (expired + damaged + refused <= dropped)
);
CREATE INDEX collector_drop_recent ON collector_drop (collector_id, reported_at);

-- What a host scan covered and what it skipped, as its collector recorded
-- it: folder names, file types, reasons and counts, never a path. Null for
-- scans from before this column, from older collectors and of repositories.
ALTER TABLE scan
    ADD COLUMN note jsonb;

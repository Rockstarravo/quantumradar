ALTER TABLE expected_scope
    DROP CONSTRAINT expected_scope_scan_hours_check,
    ADD CONSTRAINT expected_scope_scan_hours_check CHECK (scan_hours IN (0, 1, 6, 12, 24, 168));

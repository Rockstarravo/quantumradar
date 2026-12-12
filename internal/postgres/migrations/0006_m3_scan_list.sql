-- Operators list scans newest received first, for all assets or one.
CREATE INDEX scan_received ON scan (received_at DESC, id DESC);
CREATE INDEX scan_asset_received ON scan (asset_id, received_at DESC, id DESC);

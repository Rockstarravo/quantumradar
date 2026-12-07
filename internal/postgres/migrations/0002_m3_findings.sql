-- M3 slice 2: generation-ordered projection of sealed scans into findings.

CREATE TABLE projection_cursor (
    asset_id        uuid NOT NULL REFERENCES asset (id),
    scope_id        uuid NOT NULL,
    last_generation bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (asset_id, scope_id)
);

-- A finding is the current state of one fingerprint within an asset scope.
-- Fingerprints exclude observation time and mutable fact values; those are
-- summarized in fact_digest so a changed value is a change, not a new
-- finding. Timestamps come from the server clock at sealing.
CREATE TABLE finding (
    asset_id             uuid NOT NULL,
    scope_id             uuid NOT NULL,
    fingerprint          bytea NOT NULL CHECK (length(fingerprint) = 32),
    artifact_id          uuid NOT NULL,
    detector             text NOT NULL,
    evidence_type        text NOT NULL,
    identity             text,
    fact_digest          bytea NOT NULL CHECK (length(fact_digest) = 32),
    status               text NOT NULL CHECK (status IN ('new', 'changed', 'present', 'stale', 'confirmed_removed')),
    first_seen           timestamptz NOT NULL,
    last_seen            timestamptz NOT NULL,
    first_observation_id uuid REFERENCES observation (id) ON DELETE SET NULL,
    last_observation_id  uuid REFERENCES observation (id) ON DELETE SET NULL,
    last_generation      bigint NOT NULL,
    last_revision        bigint NOT NULL,
    updated_generation   bigint NOT NULL,
    PRIMARY KEY (asset_id, scope_id, fingerprint),
    FOREIGN KEY (artifact_id, asset_id) REFERENCES artifact (id, asset_id)
);
CREATE INDEX finding_asset_status ON finding (asset_id, status);
CREATE INDEX finding_freshness ON finding (last_seen) WHERE status IN ('new', 'changed', 'present');
-- FK-side indexes keep observation retention purges from scanning findings.
CREATE INDEX finding_first_observation ON finding (first_observation_id);
CREATE INDEX finding_last_observation ON finding (last_observation_id);
CREATE INDEX finding_artifact ON finding (artifact_id);

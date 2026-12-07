-- M3 slice 1: identity, expected scope, scan staging, receipts, jobs, audit.
-- Findings and projection state arrive with the projection worker.

CREATE TABLE asset (
    id                uuid PRIMARY KEY,
    kind              text NOT NULL CHECK (kind IN ('host', 'repository')),
    namespace         text NOT NULL,
    external_identity text NOT NULL,
    display_handle    text NOT NULL,
    status            text NOT NULL DEFAULT 'expected' CHECK (status IN ('expected', 'retired')),
    created_at        timestamptz NOT NULL,
    retired_at        timestamptz,
    UNIQUE (namespace, external_identity)
);

CREATE TABLE expected_scope (
    asset_id         uuid NOT NULL REFERENCES asset (id),
    scope_id         uuid NOT NULL,
    revision         bigint NOT NULL CHECK (revision >= 0),
    selector_handles text[] NOT NULL,
    detectors        text[] NOT NULL,
    freshness_hours  integer NOT NULL CHECK (freshness_hours BETWEEN 0 AND 8760),
    origin           text NOT NULL CHECK (origin IN ('csv', 'api', 'manual')),
    active           boolean NOT NULL,
    created_at       timestamptz NOT NULL,
    PRIMARY KEY (asset_id, scope_id, revision)
);
CREATE UNIQUE INDEX expected_scope_one_active ON expected_scope (asset_id, scope_id) WHERE active;

CREATE TABLE scope_generation (
    asset_id        uuid NOT NULL REFERENCES asset (id),
    scope_id        uuid NOT NULL,
    last_generation bigint NOT NULL,
    PRIMARY KEY (asset_id, scope_id)
);

CREATE TABLE collector (
    id             uuid PRIMARY KEY,
    status         text NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    version        text NOT NULL,
    capabilities   text[] NOT NULL DEFAULT '{}',
    spool_bytes    bigint,
    last_heartbeat timestamptz,
    last_scan_id   uuid,
    created_at     timestamptz NOT NULL
);

CREATE TABLE collector_assignment (
    collector_id uuid NOT NULL REFERENCES collector (id),
    asset_id     uuid NOT NULL REFERENCES asset (id),
    valid_from   timestamptz NOT NULL,
    valid_until  timestamptz,
    PRIMARY KEY (collector_id, asset_id)
);
CREATE INDEX collector_assignment_asset ON collector_assignment (asset_id);

CREATE TABLE enrollment (
    id                   uuid PRIMARY KEY,
    authorization_digest bytea NOT NULL UNIQUE CHECK (length(authorization_digest) = 32),
    asset_id             uuid NOT NULL REFERENCES asset (id),
    created_at           timestamptz NOT NULL,
    expires_at           timestamptz NOT NULL,
    consumed_at          timestamptz,
    revoked_at           timestamptz,
    collector_id         uuid REFERENCES collector (id)
);
CREATE INDEX enrollment_asset ON enrollment (asset_id);

CREATE TABLE collector_certificate (
    issuer_id         text NOT NULL,
    serial            text NOT NULL,
    collector_id      uuid NOT NULL REFERENCES collector (id),
    public_key_digest bytea NOT NULL CHECK (length(public_key_digest) = 32),
    not_before        timestamptz NOT NULL,
    not_after         timestamptz NOT NULL,
    revoked_at        timestamptz,
    PRIMARY KEY (issuer_id, serial)
);
CREATE INDEX collector_certificate_collector ON collector_certificate (collector_id);

CREATE TABLE scan (
    id               uuid PRIMARY KEY,
    collector_id     uuid NOT NULL REFERENCES collector (id),
    asset_id         uuid NOT NULL,
    scope_id         uuid NOT NULL,
    revision         bigint NOT NULL,
    generation       bigint NOT NULL,
    mode             text NOT NULL CHECK (mode IN ('full', 'incremental')),
    source           text NOT NULL CHECK (source IN ('host', 'git')),
    contract_version integer NOT NULL,
    commit_id        text,
    started_at       timestamptz NOT NULL,
    received_at      timestamptz NOT NULL,
    state            text NOT NULL CHECK (state IN ('open', 'sealed', 'expired')),
    outcome          text CHECK (outcome IN ('complete', 'partial', 'failed')),
    batch_count      integer,
    finished_at      timestamptz,
    sealed_at        timestamptz,
    coverage         jsonb,
    omissions        text[],
    projected_at     timestamptz,
    FOREIGN KEY (asset_id, scope_id, revision) REFERENCES expected_scope (asset_id, scope_id, revision),
    UNIQUE (asset_id, scope_id, generation),
    UNIQUE (id, asset_id),
    CHECK (source <> 'git' OR commit_id IS NOT NULL),
    CHECK ((state = 'sealed') = (outcome IS NOT NULL AND sealed_at IS NOT NULL))
);
CREATE INDEX scan_scope_generation ON scan (asset_id, scope_id, generation DESC);
CREATE INDEX scan_collector ON scan (collector_id);
CREATE INDEX scan_open ON scan (received_at) WHERE state = 'open';

CREATE TABLE ingest_receipt (
    collector_id   uuid NOT NULL REFERENCES collector (id),
    operation      text NOT NULL,
    resource_key   text NOT NULL,
    request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
    resource_id    uuid NOT NULL,
    created_at     timestamptz NOT NULL,
    PRIMARY KEY (collector_id, operation, resource_key)
);

CREATE TABLE scan_batch (
    scan_id           uuid NOT NULL REFERENCES scan (id),
    sequence          integer NOT NULL CHECK (sequence BETWEEN 0 AND 99999),
    digest            bytea NOT NULL CHECK (length(digest) = 32),
    observation_count integer NOT NULL,
    accepted_at       timestamptz NOT NULL,
    PRIMARY KEY (scan_id, sequence)
);

CREATE TABLE artifact (
    id             uuid PRIMARY KEY,
    asset_id       uuid NOT NULL REFERENCES asset (id),
    kind           text NOT NULL,
    stable_locator text NOT NULL,
    created_at     timestamptz NOT NULL,
    UNIQUE (asset_id, kind, stable_locator),
    UNIQUE (id, asset_id)
);

CREATE TABLE observation (
    id               uuid PRIMARY KEY,
    scan_id          uuid NOT NULL,
    asset_id         uuid NOT NULL,
    sequence         integer NOT NULL,
    item_ordinal     integer NOT NULL,
    artifact_id      uuid NOT NULL,
    detector         text NOT NULL,
    detector_version text NOT NULL,
    source           text NOT NULL,
    evidence_type    text NOT NULL,
    confidence       text NOT NULL,
    line             bigint,
    algorithm        text,
    purpose          text,
    key_bits         integer,
    curve            text,
    library          text,
    library_version  text,
    observed_at      timestamptz NOT NULL,
    FOREIGN KEY (scan_id, sequence) REFERENCES scan_batch (scan_id, sequence),
    FOREIGN KEY (scan_id, asset_id) REFERENCES scan (id, asset_id),
    FOREIGN KEY (artifact_id, asset_id) REFERENCES artifact (id, asset_id),
    UNIQUE (scan_id, sequence, item_ordinal)
);
CREATE INDEX observation_artifact ON observation (artifact_id);

CREATE TABLE job (
    id              uuid PRIMARY KEY,
    kind            text NOT NULL,
    dedupe_key      text NOT NULL,
    state           text NOT NULL CHECK (state IN ('pending', 'leased', 'done', 'failed')),
    lease_until     timestamptz,
    fencing         bigint NOT NULL DEFAULT 0,
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL,
    diagnostic_code text,
    created_at      timestamptz NOT NULL,
    UNIQUE (kind, dedupe_key)
);
CREATE INDEX job_claimable ON job (next_attempt_at) WHERE state IN ('pending', 'leased');

CREATE TABLE audit_event (
    id             uuid PRIMARY KEY,
    at             timestamptz NOT NULL,
    principal_kind text NOT NULL,
    principal_id   text NOT NULL,
    action         text NOT NULL,
    target_id      text NOT NULL,
    outcome        text NOT NULL,
    request_id     uuid
);
CREATE INDEX audit_event_at ON audit_event (at);

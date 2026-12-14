-- M4 piece 3: what operators say about each host, and each finding's
-- stored priority.

-- A host's context. Unset facts stay unknown (or null for years); the
-- assessment then uses its documented defaults and says so.
ALTER TABLE asset
    ADD COLUMN context_sensitivity text NOT NULL DEFAULT 'unknown'
        CHECK (context_sensitivity IN ('low', 'moderate', 'high', 'unknown')),
    ADD COLUMN context_confidentiality_years integer
        CHECK (context_confidentiality_years BETWEEN 0 AND 200),
    ADD COLUMN context_exposure text NOT NULL DEFAULT 'unknown'
        CHECK (context_exposure IN ('internet', 'internal', 'isolated', 'unknown')),
    ADD COLUMN context_criticality text NOT NULL DEFAULT 'unknown'
        CHECK (context_criticality IN ('low', 'moderate', 'high', 'unknown')),
    ADD COLUMN context_revision bigint NOT NULL DEFAULT 0 CHECK (context_revision >= 0);

-- A finding needs ranking when its evidence changes, its host's context
-- changes, or the rules or policy change. Existing findings start unranked.
ALTER TABLE finding ADD COLUMN needs_assessment boolean NOT NULL DEFAULT true;
CREATE INDEX finding_needs_assessment ON finding (asset_id, scope_id, fingerprint) WHERE needs_assessment;

-- One stored assessment per finding. The sort columns are positions in
-- the fixed sort order (tier, reach, criticality, key exchange first), not
-- a score; they exist so the database can page in that order. The facts
-- the assessment used are kept, so it can be ranked again after evidence
-- retention removes the observation.
CREATE TABLE finding_assessment (
    asset_id          uuid NOT NULL,
    scope_id          uuid NOT NULL,
    fingerprint       bytea NOT NULL,
    priority          text NOT NULL CHECK (priority IN ('high', 'medium', 'low', 'unknown')),
    tier_position     smallint NOT NULL CHECK (tier_position BETWEEN 0 AND 3),
    reach_position    smallint NOT NULL CHECK (reach_position BETWEEN 0 AND 3),
    critical_position smallint NOT NULL CHECK (critical_position BETWEEN 0 AND 3),
    purpose_position  smallint NOT NULL CHECK (purpose_position BETWEEN 0 AND 1),
    key_bits          bigint CHECK (key_bits >= 0),
    assumed           boolean NOT NULL,
    assessment        jsonb NOT NULL CHECK (jsonb_typeof(assessment) = 'object' AND octet_length(assessment::text) <= 32768),
    artifact_kind     text NOT NULL,
    algorithm         text,
    library           text,
    purpose           text,
    ruleset_digest    text NOT NULL,
    policy_version    text NOT NULL,
    context_revision  bigint NOT NULL,
    assessed_at       timestamptz NOT NULL,
    PRIMARY KEY (asset_id, scope_id, fingerprint),
    FOREIGN KEY (asset_id, scope_id, fingerprint) REFERENCES finding (asset_id, scope_id, fingerprint) ON DELETE CASCADE
);
CREATE INDEX finding_assessment_priority ON finding_assessment (priority);

-- The rules and policy the stored assessments rest on. When the server
-- starts with others, every finding is ranked again.
CREATE TABLE assessment_basis (
    id             boolean PRIMARY KEY DEFAULT true CHECK (id),
    ruleset_digest text NOT NULL,
    policy_version text NOT NULL
);

-- The headline rating: the strictest of the authorities' ratings of a
-- finding (4 broken, 3 disallowed, 2 deprecated, 1 acceptable, 0 unknown),
-- so findings can be listed by it. Existing rows start at 0 and are ranked
-- again when the ruleset digest or policy version changes.
ALTER TABLE finding_assessment
    ADD COLUMN headline_severity smallint NOT NULL DEFAULT 0 CHECK (headline_severity BETWEEN 0 AND 4);

CREATE INDEX finding_assessment_headline ON finding_assessment (headline_severity);

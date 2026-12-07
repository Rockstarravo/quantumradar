-- M3 slice 4: audit events carry a request ID and a normalized outcome so
-- operator actions, denials and failures can be listed and traced.

-- Scan sealing recorded the scan outcome as the audit outcome. The action
-- was allowed whatever the scan outcome was, so move it into the action.
UPDATE audit_event SET action = 'scan.seal.' || outcome, outcome = 'success'
    WHERE action = 'scan.seal';
UPDATE audit_event SET outcome = 'allowed' WHERE outcome = 'success';
ALTER TABLE audit_event ADD CONSTRAINT audit_event_outcome CHECK (outcome IN ('allowed', 'denied', 'failed'));

-- Scope targets used "asset/scope"; targets are restricted to [A-Za-z0-9_.:-].
UPDATE audit_event SET target_id = replace(target_id, '/', ':') WHERE action = 'scope.revise';

-- Events written before request IDs existed get a fresh one, so every event
-- has a stable handle; it does not correlate with any HTTP request.
UPDATE audit_event SET request_id = gen_random_uuid() WHERE request_id IS NULL;
ALTER TABLE audit_event ALTER COLUMN request_id SET NOT NULL;

-- Identifiers are bounded tokens, enforced here as well as in code, so the
-- listing never returns a value outside the API's token pattern.
ALTER TABLE audit_event ADD CONSTRAINT audit_event_tokens CHECK (
    principal_kind ~ '^[a-z_]{1,15}$' AND principal_id ~ '^[A-Za-z0-9_.:-]{1,80}$'
    AND action ~ '^[A-Za-z0-9_.:-]{1,96}$' AND target_id ~ '^[A-Za-z0-9_.:-]{1,96}$');

-- Operator status changes carry a bounded reason code.
ALTER TABLE audit_event ADD COLUMN reason_code text CHECK (reason_code ~ '^[A-Za-z0-9_.:-]{1,96}$');

-- Newest-first keyset listing.
DROP INDEX audit_event_at;
CREATE INDEX audit_event_at_id ON audit_event (at DESC, id DESC);

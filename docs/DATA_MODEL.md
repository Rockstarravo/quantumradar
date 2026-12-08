# PostgreSQL data model

Proposed logical schema. UUIDs unless otherwise indicated, UTC timestamps, and non-null fields except optional attributes marked below. One administrative installation per trust boundary. This design has no cross-tenant hosting contract.

| Relation | Keys, fields and constraints |
| --- | --- |
| asset | PK id; kind host/repository; stable namespace and external identity unique together; status expected/retired; sanitized display label, created_at, optional retired_at; clone paths and hostnames are not identity keys |
| expected_scope | PK (asset_id, scope_id, revision), asset FK; authorized selector references, expected detector capabilities, freshness window; source CSV/API/manual; immutable revisions and at most one active revision per scope |
| collector | PK id; status active/suspended/revoked; version, capabilities, optional last_heartbeat and last_scan; last_seen never implies scan success |
| collector_assignment | PK (collector_id, asset_id); validity interval; FK collector and asset |
| enrollment | PK id; unique authorization digest, assigned asset FK, expires_at, optional consumed_at and revoked_at; pending CSR binding optional |
| collector_certificate | Unique serial per issuer, collector FK, public-key digest, validity interval, optional revoked_at; PK (issuer_id, serial) |
| scan | PK id; FK collector and (asset_id, scope_id, revision) to expected_scope; server-assigned monotonically increasing generation per asset/scope; full/incremental; contract_version; cutoff or commit optional for host and mandatory commit for source; state open/sealed/expired; outcome complete/partial/failed at finalize; start/end, coverage counters, omission codes, projected_at optional |
| ingest_receipt | PK (collector_id, operation, resource_key); canonical request SHA-256 and outcome reference; batch resource key includes scan_id and sequence. No raw request in receipt. |
| scan_batch | PK (scan_id, sequence), scan FK; digest, observation_count, accepted_at |
| artifact | PK id; FK asset; unique (asset_id, kind, stable_locator); sanitized locator handle; artifact kind |
| observation | PK id; FK batch and artifact; unique (scan_id, sequence, item_ordinal); detector id/version, source kind, evidence type, confidence, sanitized location, structured facts, observed_at. Unknown fact fields are SQL/JSON null, never empty placeholders. |
| finding | PK (asset_id, scope_id, fingerprint); first/last observation FK where retained, first/last seen, last applied generation, status new/changed/present/stale/confirmed_removed |
| ruleset | PK id; unique (publisher_epoch, release_version, digest); schema version, verified metadata provenance, activation records separate |
| policy_version | PK id; immutable local policy, author principal and digest |
| assessment | PK (observation_id, ruleset_id, policy_id); separate quantum exposure, classical classification and migration priority, plus structured explanation/citations and missing facts; versioned history |
| job | PK id; kind, unique (kind, dedupe_key); lease_until, fencing generation, next_attempt_at, attempts, state, bounded diagnostic code |
| audit_event | PK id; time, principal kind/id, action, sanitized target id, outcome and request id. Append permissions separate from read/admin. |
| export | PK id; requester principal, format, snapshot generation, status, expires_at, bounded internal result reference |

Composite foreign keys or equivalent Db constraints enforce the same asset through scan, artifact and finding references. Index scans by (asset_id, scope_id, generation DESC), observations by artifact and scan, findings by asset/status and jobs by due time for claimable states. FK-side indexes prevent avoidable retention stalls. Measure plans with realistic cardinalities before partitioning.

The same natural request identity plus digest returns the original result; different content under that identity returns 409. Use RFC 8785 canonical JSON for digests after strict JSON and duplicate-key validation. Finalize locks the scan, checks contiguity of sequences 0 through batchCount minus one and atomically seals plus schedules projection. Reject batches after seal except exact replays; expire abandoned scans as incomplete. Keep receipt identities through the retention window for their scans; after purge reject retired operation IDs via tombstones within the replay horizon. Collectors drop spool entries older than the replay horizon and report local omission. Identity revocation takes precedence over replay.

Fingerprint uses versioned detector family, typed finding identity and stable locator, deliberately excluding observed timestamp and mutable fact values. Preserve all sightings. Project sealed scans in generation order per asset/scope; expire stalled predecessors before proceeding, and pass over a predecessor whose projection failed permanently in the same way: it is never applied, stays visible as failed, and an operator retry turns it into late input once successors have been applied. Late historical input stays diagnostic and cannot rewrite newer state. Mark missing findings stale by freshness policy; confirm removal only via a newer complete full run of the same scope revision whose coverage for the finding's detector has a known eligible count with every eligible unit visited (none skipped, unsupported, inaccessible or over budget), reported by the same detector version that last saw the finding. A finding last seen by another detector version is never confirmed removed by this run; it goes stale by freshness instead. If rules or scope change incompatibly, surface unknown coverage until compatible reconciliation or explicit retirement. Coverage reports expected, registered, complete, partial, failed, stale and unknown with explicit denominators and query timestamp.

Retention proposal is 90 days for observations, 365 for assessment summaries and audit, 24 hours for exports, 7 days for unsealed scans and spool retry. Retained assessments copy sanitized provenance before observations are purged, with nullable historical FKs and original evidence digest retained. Keep current finding provenance while the finding is active. Purge exports and historical dependencies in bounded jobs with audit; expire backups separately. Activation and restore preserve collector revocation and trusted knowledge metadata floors.

M3 introduces schema/version tables, identity, coverage, scans, receipts and jobs before enabling managed ingress. M4 adds assessment and knowledge; M5 adds exports. Use expand/backfill/validate/contract migrations with one migration leader, compatible old/new binaries during rollout, backups before irreversible changes, and rehearsed forward recovery or restore. [API contract](api/openapi.yaml)

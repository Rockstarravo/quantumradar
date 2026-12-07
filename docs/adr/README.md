# Architecture decision records

All records are proposed. Owner approval is recorded in [Status](../STATUS.md).

## ADR-001 — Modular Go backend with PostgreSQL jobs

Choose Go binaries with one inventory database, a separate worker process, and a React UI served with the operator API. PostgreSQL provides transactions across ingest and job scheduling. Separate services with a message broker would add deployment and consistency dependencies before load warrants them. API and workers can scale independently. Revisit if the M3 write/queue target fails after indexing and batching.

## ADR-002 — Evidence-first scanning and reconciliation

Choose Linux first and Go, Java and Python source fixtures. Preserve typed immutable observations with detector, revision and scope provenance. Infer usage in assessments only with stated rationale. Snapshot replacement would erase history and create false removals after partial scans. Full reconciliation requires unchanged or explicitly compatible detector capabilities and covered scope. The tradeoff is larger history and more explicit projection logic.

## ADR-003 — Scoped collector mTLS

Use collector-generated client keys, expiring one-use enrollment authorization and first-party revocation checks. Shared bearer credentials simplify setup but broaden compromise and complicate attribution. Use OIDC for human operators with an operator-managed provider. This design adds CA and provider operations. An offline standalone collector needs neither.

## ADR-004 — Independent TUF knowledge releases

Use a pinned TUF root and threshold-signed release metadata for inert versioned rules. Plain signature verification would omit expiry, snapshot consistency and rotation semantics. Persist trusted versions per installation. Audited activation of a retained ruleset is independent of TUF fetch state. The tradeoff is recurring timestamp and key-custody operations.

## ADR-005 — Portable deployment and data ownership

Use Compose as the reference installation with OCI images and standard Postgres and TLS interfaces. Offer native collector packages and an offline knowledge import. An orchestrator-first topology would raise minimum deployment requirements. Treat retention and privacy as site-controlled settings with bounded defaults, audit and explicit restore procedures. Keep existing MIT text and request an explicit license decision for the separate official rules repository.

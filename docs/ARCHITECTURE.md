# V1 system architecture

M0 proposal for owner approval. [Engineering baseline](ENGINEERING_BASELINE.md) governs scope. [Status](STATUS.md) records decisions and open issues.

```mermaid
flowchart LR
  FS[Authorized Linux roots] --> H[Host collector]
  Git[Pinned Git revision] --> S[Source scanner]
  H --> L[Standalone sanitized JSON]
  H --> Q[Bounded local spool]
  S --> Q
  Q -->|mTLS| I[Collector API]
  O[Operator / React UI] -->|User auth| A[Operator API]
  I --> P[(PostgreSQL)]
  A --> P
  W[Durable workers] <--> P
  K[Official knowledge publisher] -->|Signed metadata and data| U[Update verifier]
  U --> P
  A --> E[JSON / CycloneDX CBOM]
```

## Component interactions

1. A scan runs against a versioned authorized scope. A local scheduler or server-supplied declarative plan selects roots already permitted by local policy, detector versions, budget and scan mode. Plans carry an ID and revision. The collector intersects them with its local policy and reports skipped scopes. Standalone mode writes the same sanitized evidence envelope and coverage summary with local identifiers and needs neither a server nor enrollment.
2. Detectors emit typed facts and structured omission codes. The scanner normalizes identifiers, applies local privacy policy and validates the allowlisted wire model before writing files or logs. Spool records survive restart and retry in order per scan. On quota exhaustion pause new managed scans and report backpressure. A truncated scan is partial and cannot reconcile removals.
3. Ingest authenticates the collector and checks the assigned asset, schema, sizes and operation identity before writing a transaction. Start records a scan, numbered batches stage immutable observations, finalize seals the expected sequence and queues projection. Unsealed evidence is visible only through scan diagnostics. The API acknowledges transactions after commit. A collector can discard acknowledged spool entries and recover from a lost response by replaying the same operation.
4. Workers lease bounded durable jobs, keep a fencing generation, and apply projection changes and completion in one transaction. Reconcile a single asset/scope at a time with an authoritative generation check. Project positive evidence from sealed partial runs; only an eligible full reconciliation confirms removal. Assessment workers pin an immutable ruleset and local policy version. Reads and exports expose the projected generation, assessment versions, and pending or failed counts.
5. Operators register expected assets independently of scanning. Coverage for an asset is derived from authorized scope, scan outcome, completeness and freshness. Inventory, assessment and coverage remain independently queryable. Exports use a consistent bounded snapshot and validate the versioned CBOM mapping before release.
6. The knowledge publisher releases inert data independently of binaries. The verifier activates a validated compatible ruleset and durably requests reassessment. Publisher access is outbound only and carries no discovery data.

## As built (M3 in progress)

What runs today and how it connects. Dashed boxes are planned M3 work, not yet built. The proposal above remains the target.

```mermaid
flowchart LR
  subgraph Host["Each scanned Linux host"]
    POL[Local policy file<br/>root-owned, selector to root and excludes]
    C[Collector<br/>scan, enroll, managed-run]
    ST[(State dir 0700<br/>credentials.pem, locator.key)]
    SB[Sandboxed parser workers<br/>seccomp, no network]
    POL --> C
    C <--> ST
    C --> SB
  end
  subgraph Server["Server process, rate limited"]
    EN[":8443 Enrollment<br/>TLS, one-time token"]
    CA[":9443 Collector API<br/>mTLS: plans, heartbeat,<br/>upload, renewal"]
    OP[":10443 Operator API<br/>OIDC bearer, BFF login,<br/>CSRF, audit"]
    IS[Built-in certificate issuer]
    EN --> IS
    CA --> IS
  end
  KC[Keycloak 26.8.2<br/>roles operator, admin]
  U[Operators<br/>browser or API client]
  ADM[server admin CLI]
  PG[(PostgreSQL 16<br/>assets, scopes, collectors, certs,<br/>scans, batches, findings, jobs, audit)]
  W[Worker<br/>projection jobs with lease and fencing,<br/>expire open scans, mark stale]
  C -->|enroll| EN
  C <-->|mTLS| CA
  U -->|HTTPS| OP
  U -->|login PKCE| KC
  KC -->|tokens, JWKS| OP
  EN --> PG
  CA --> PG
  OP --> PG
  ADM --> PG
  W <--> PG
  UI[Web UI]:::planned -.-> OP
  SP[Collector spool]:::planned -.-> CA
  GS[Git scanner upload]:::planned -.-> CA
  EX[CBOM export]:::planned -.-> OP
  classDef planned stroke-dasharray: 5 5,fill:#f8f9fa
```

Data path: the collector fetches its plans, intersects them with local policy, scans, then uploads start, numbered batches and finalize. Finalize seals the scan and queues a projection job. The worker projects the sealed scan into findings. It removes a finding only after a complete, full scan with known coverage of the same scope revision.

## Proposed repository structure

| Path | Responsibility and allowed dependencies |
| --- | --- |
| `cmd/{collector,scanner,server,worker}` | Composition and lifecycle wiring |
| `internal/discovery/{host,source}` | Platform and language detectors, shared schemas and sanitization |
| `internal/discovery/{scan,spool}` | Budgets, plans, local output, durable upload |
| `internal/contracts` | Versioned evidence and wire types, no storage dependency |
| `internal/{inventory,coverage,assessment}` | Domain behavior with injected repositories and clock |
| `internal/{httpapi,identity,postgres,jobs}` | HTTP and auth enforcement, persistence and leases |
| `internal/{knowledge,export,scm}` | Verification, presentation mapping and read-only provider adapters |
| `web/`, `deploy/compose/`, `testdata/`, `docs/` | React console, reference topology, synthetic fixtures, design contracts |

This is a dependency direction, not a requirement to create empty packages. HTTP and SQL adapters depend on domain contracts; detectors do not depend on server modules. Keep SQL near Postgres adapters. Keep release tooling and fixtures for the official rules in a separate proposed repository. Only the bundled verified baseline and compatibility tests belong in the application repository.

## Independent architecture review

| Component | Gap or risk in the baseline | Proposed mitigation and remaining gate |
| --- | --- | --- |
| Host | Authorized paths are vulnerable to path races, host privilege creep and incomplete enumeration. | Descriptor-relative traversal and explicit omission reporting. Prove filesystem budgets and coverage in M1. |
| Source and SCM | Imports, calls and deployed usage can be conflated. Checkout filters and mutable refs undermine reproducibility. | Scan Git objects at a commit, preserve evidence type, never checkout or invoke project code. Verify provider least privilege in M6. |
| Identity | Revocable identity is required but enrollment delivery, rotation and proxy trust are undefined. | End-to-end mTLS, scoped one-time authorization, application revocation and explicit CA recovery design. Approve custody in M0. |
| Inventory | Retry, out-of-order scans, changed detector capabilities and duplicate sightings can corrupt lifecycle. | Immutable observations, sequenced staging, versioned coverage and fenced projections. Verify concurrency in M3. |
| Coverage | Expected assets and detection accuracy have different denominators. Unassigned scope could look complete. | Report source and counts for both, flag unknown scope and report benchmark recall separately. |
| Assessment | Standards and organizational priorities can drift. Missing context can create false safety or urgency. | Version official rules and local policy independently, store unknown explicitly and show explanations. Validate citations and precedence in M4. |
| Knowledge | A signed file alone cannot provide freshness, recovery or safe rotation. | TUF metadata and durable trust state. Approve publisher roles, keys and offline recovery. |
| Queue and database | One relational store simplifies operations but can saturate with history and reassessment. | Lease jobs, cap batches, index current reads and measure write/WAL/restore budgets before considering partitions or separate storage. |
| UI and export | High-cardinality searches/exports can exhaust database capacity. CBOM format may flatten crucial context. | Keyset pagination, bounded asynchronous exports, schema and evidence traceability tests. |
| Operations and releases | Runtime, identity provider, signing custody and compatibility matrix are unselected. | Approve topology and delivery model, run real backup/restore and test upgrade compatibility before release. |
| Licensing | Repository already has MIT text, while dependency and official knowledge distribution terms are unresolved. | Preserve MIT. Confirm official KB license, third-party attribution and license compatibility before bundled distribution. |

[ADRs](adr/README.md) · [Discovery support](DISCOVERY_SUPPORT.md) · [Storage](DATA_MODEL.md) · [API](api/openapi.yaml) · [Security](SECURITY.md) · [Knowledge](KNOWLEDGE_BASE.md) · [Operations and roadmap](OPERATIONS_AND_ROADMAP.md)

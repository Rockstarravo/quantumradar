# Status

V1 requirements approved in [Engineering baseline](ENGINEERING_BASELINE.md). M0 documentation prepared for owner review. M1 is gated on owner approval. Application implementation and runtime verification have yet to begin.

| Deliverable | Location |
| --- | --- |
| Architecture review, interactions, layout | [Architecture](ARCHITECTURE.md) |
| Proposed decision records | [ADRs](adr/README.md) |
| Host and code coverage targets | [Discovery support](DISCOVERY_SUPPORT.md) |
| Relational design, retention, migration plan | [Data model](DATA_MODEL.md) |
| HTTP interface and protocol invariants | [OpenAPI](api/openapi.yaml), [protocol notes](api/README.md) |
| Collector authentication and threat model | [Security](SECURITY.md) |
| Signed releases and reassessment | [Knowledge base](KNOWLEDGE_BASE.md) |
| Deployment, acceptance and dependencies | [Operations and roadmap](OPERATIONS_AND_ROADMAP.md) |

## Owner decisions

| Decision | M0 recommendation | Dependency |
| --- | --- | --- |
| Stack, support and evidence scope | ADRs 001/002; Linux first, Go/Java/Python static detection; adopt tested capability slices | M1 |
| Identity and operating boundary | ADR 003; one installation per administrative boundary, site OIDC and private CA, scoped mTLS | M3 |
| Inventory and contracts | Approve sequenced ingestion, generation-fenced reconciliation and wire/schema boundaries | M1 wire envelope; M3 persistence |
| Knowledge trust and licensing | ADR 004; approve publisher key roles, assign custodians, resolve official rules license; retain existing MIT text | M4 |
| Deployment, privacy and target profile | ADR 005; Compose as reference, approve retention and benchmark/restore gates | M1 collector budget; M3 operational profile |
| Export compatibility | Confirm pinned CycloneDX schema and evidence mapping at M5 design checkpoint | M5 |

## Assumptions and outstanding issues

No mandatory infrastructure service beyond the managed platform dependencies listed in the baseline. Existing MIT license was verified in the checkout. Benchmarks and platform support rows are targets. Parser choices, exact migrations, CBOM schema version, production custody assignments and benchmark baselines require milestone verification. The architecture review identifies parser/secret leakage, cross-asset access, false removals, stale trust state and database contention as release risks. Controls and gates are linked above.

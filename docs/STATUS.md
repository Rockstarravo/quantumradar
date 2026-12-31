# Status

V1 requirements approved in [Engineering baseline](ENGINEERING_BASELINE.md). M0 documentation is in [PR #2](https://github.com/Rockstarravo/quantumradar/pull/2). The owner authorized M1 implementation and required tests alongside critical code and API changes. M1 is in progress.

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

## 2026-12-16 · Operator review

Host drafts keep their starting revision. When a newer revision arrives, the operator sees the saved values and can discard the draft. Sensitivity stays informational in policy 1. The console distinguishes migration priority from protocol assurance, scopes federal dates, shows evidence type, and links enrollment to host scans and findings. This covers U1 and parts of U2–U4, R4, R5 and R9. Tested conflict handling with an isolated React harness and simulated responses. Full browser verification remains in CI.

## Owner decisions

| Decision | M0 recommendation | Dependency |
| --- | --- | --- |
| Stack, support and evidence scope | ADRs 001/002; Linux first, Go/Java/Python static detection; adopt tested capability slices | M1 |
| Identity and operating boundary | ADR 003; one installation per administrative boundary, site OIDC and private CA, scoped mTLS. **Approved 2026-12-07:** built-in issuer signs collector certificates from an operator-provided intermediate (root offline); operator login targets Keycloak specifically. **Approved 2026-12-07 (go-ahead on recommendations):** current Keycloak release, bundled in the development Compose file, roles from a configurable claim defaulting to `realm_access.roles` | M3 |
| Inventory and contracts | Approve sequenced ingestion, generation-fenced reconciliation and wire/schema boundaries. **Approved 2026-12-07:** managed collectors derive stable per-asset locators with a keyed hash under a collector-held secret, so locators stay stable across scans without exposing paths | M1 wire envelope; M3 persistence |
| Knowledge trust and licensing | ADR 004; approve publisher key roles, assign custodians, resolve official rules license; retain existing MIT text | M4 |
| Deployment, privacy and target profile | ADR 005; Compose as reference, approve retention and benchmark/restore gates | M1 collector budget; M3 operational profile |
| Export compatibility | Confirm pinned CycloneDX schema and evidence mapping at M5 design checkpoint | M5 |

## Assumptions and outstanding issues

No mandatory infrastructure service beyond the managed platform dependencies listed in the baseline. Existing MIT license was verified in the checkout. Benchmarks and platform support rows are targets. Parser choices, exact migrations, CBOM schema version, production custody assignments and benchmark baselines require milestone verification. The architecture review identifies parser/secret leakage, cross-asset access, false removals, stale trust state and database contention as release risks. Controls and gates are linked above.

## M1 implementation and verification

The first slice implements descriptor-based Linux traversal. Entries are opened relative to the authorized root with symlink and mount crossing restrictions. Only regular files reach detector callbacks. The walker caps entry enumeration and directory depth and reports omissions without returning filesystem paths or raw callback errors. It requires Linux `openat2` and procfs and fails closed if the required facilities are unavailable.

Eight tests passed on Linux amd64, including external and internal symlinks, directory replacement during scanning, an actual procfs mount boundary, FIFO exclusion, permission failure, cancellation, invalid limits and callback error redaction. Ten shuffled race-enabled runs passed at 87.5% statement coverage. Go vet and Linux arm64 cross-compilation passed. Arm64 runtime and filesystem failure-path coverage remain open.

The complete detector set, parser isolation, resource benchmarks and the full M1 acceptance matrix remain pending. Managed HTTP API implementation is scheduled for M3. Review and run regression tests for each critical behavior before advancing to the next milestone.

The bounded X.509 parser now handles single DER certificates and certificate-only PEM bundles. It emits public key algorithm, available key size and curve, and validity dates. It rejects malformed and mixed inputs as a whole. Subjects, hostnames, raw payloads and parser errors stay out of its output.

Verification on Linux amd64 passed ten shuffled race-enabled runs at 91.8% statement coverage for the host package. A short X.509 fuzz run passed 150,155 inputs. Go vet and Linux arm64 cross-compilation also passed. That run preceded standalone integration.

The standalone Linux command now scans an authorized root, supports explicit root-relative exclusions, and emits JSON with bounded traversal, input and observation counts. Its first detector slices cover X.509, single-line OpenSSH and SPKI PEM public keys, literal crypto settings in named OpenSSL/OpenSSH/nginx config files, and allowlisted installed dpkg packages. Opaque locators are scoped to one run. Reported settings and package presence are evidence of configuration and installation, respectively. Config includes and dynamic forms are not evaluated. Package version extraction, managed collector features, and resource enforcement beyond the standalone limits remain open.

Latest Linux amd64 verification passed ten shuffled race-enabled suite runs, Go vet and arm64 cross-build. Statement coverage was 77.8% for the command and 89.3% for the host package. The certificate fixture set identified 30/30 positives and rejected 30/30 negatives; the corresponding public key fixture set passed the same counts. The scoped benchmark enumerated 10,000 sparse non-candidates with 1 GiB logical size in 45.5 ms in one run. It excludes detector parsing load and does not satisfy the full M1 performance gate. Native arm64 execution remains unverified.


Standalone ELF64 discovery now reports allowlisted dynamic link dependencies for executable files with ELF magic and shared-object candidates. It bounds input bytes, program headers, dynamic entries and string lookups, with no ELF loader or execution. It reports `linked` evidence. Ten shuffled race-enabled runs passed, with 86.9% host-package statement coverage and 77.8% command coverage. An ELF fuzz run passed 120,413 inputs. Go vet, arm64 cross-build, and a native OpenSSL executable smoke test passed. ELF32, native arm64 runtime, parser isolation, and the full M1 acceptance suite remain unverified.


Optional process-map discovery now accepts up to 64 explicitly selected PIDs and inspects only permitted procfs maps. It deduplicates selections, applies cumulative byte and observation limits, and reports inaccessible and budget-limited processes as partial. Mapped libraries are emitted as `loaded` evidence, with no raw paths, addresses or PIDs in the report. Ten shuffled race-enabled runs passed at 87.4% host-package and 82.4% command statement coverage. Go vet, arm64 cross-build and a native smoke test with a selected process mapping libcrypto passed.

Parser isolation remains in progress. The workspace does not implement Landlock and Bubblewrap's network namespace setup was denied. A disposable probe successfully installed a thread-synchronized seccomp filter and demonstrated a blocked file open. The probe established that seccomp is viable in this workspace.


The standalone command now routes X.509, public-key and ELF parsing through a dedicated process with a thread-synchronized seccomp allowlist. Requests and replies use bounded stdio. The worker has a CPU limit, a soft Go heap target and a parent deadline. The parent validates returned algorithm, curve and library names before recording evidence. Worker startup, confinement and protocol failures are reported as omissions. Config, dpkg and procfs map parsing still ran in-process in that initial slice.

Isolation tests verified denial of file opens, sockets, exec and process creation, including file-open denial from another worker thread. Three shuffled race-enabled runs, Go vet, an arm64 cross-build, and native isolated certificate, public-key and ELF smoke tests passed. Race-suite statement coverage was 57.5% for the command and 87.3% for the host package. The subprocess restriction test cannot emit Go coverage files from inside the sandbox. That verification preceded isolation of the remaining parsers.


Configuration, dpkg and process-map parsing now also run in the restricted worker, with the parent validating canonical output values. The isolation gate caught that the amd64 Go runtime uses the thread-only clone flags with optional CLONE_SETTLS. The filter now permits that exact flag variation and continues to deny process creation. Ten shuffled runs, three shuffled race-enabled runs, Go vet, and an arm64 cross-build passed. Native arm64 runtime remains unverified.

A standalone binary run enumerated 10,000 files totaling 1 GiB logical size, including 1,000 isolated certificate parses and 9,000 sparse non-candidates. It completed in 2.28 s with 2.71 s aggregate child CPU time and reported child maximum RSS of 11,052 KiB. Child RSS is not a combined peak for the collector and workers. The observed CPU-to-wall ratio of 1.19 exceeds the proposed one-core average target. The full mixed-detector performance and labeled accuracy gates remain open.

## 2026-12-06 acceptance update

Added labeled synthetic presence/absence checks with 30 positives and 30 negatives each for configuration, dpkg, ELF and process maps. Together with the existing certificate and public-key sets, all six fixture slices passed. The suite also passed shuffled race tests, Go vet and arm64 cross-compilation. These are synthetic slices, not fleet-wide recall measurements.

The 10,000-file benchmark with 1,000 isolated certificate parses finished in 4.10 s with 4.82 s CPU time (1.18 cores). A single-scheduler worker experiment produced a partial scan at load and was reverted. The one-core budget, representative mixed-detector profile, and native arm64 runtime verification remain open. The current workspace is amd64. Native M1 verification needs an authorized arm64 runner or host. M2 remains gated on M1 acceptance. Production OIDC/CA, retention, knowledge signing/ownership, and export decisions are tracked above.

## Native Linux arm64 verification

The owner authorized use of a hosted GitHub Actions runner. Commit `e6f30f8790b54654de42ff6db012f66c47e35f71` on `verify/m1-linux-arm64` passed [run 47608457730](https://github.com/Rockstarravo/quantumradar/actions/runs/47608457730) on Ubuntu 24.04 arm64. The workflow confirmed native Linux arm64 and passed dependency verification, three shuffled race-enabled runs, seccomp tests, Go vet, and a native collector build. GitHub reported a Node.js 20 action-runtime deprecation warning and ran the pinned actions on Node.js 24. This clears native verification for the tested revision and host. The representative mixed-detector resource test and one-core CPU target remain open.

A matched CPU comparison scanned identical bytes in 1,000 files on the amd64 workspace. Across three runs, non-candidates each used 0.010–0.012 s CPU; certificate candidates using the isolated parser used 4.393–4.503 s CPU. Both workloads completed. The result locates the cost in the candidate path (worker startup, transport and parsing together), with their individual costs still unmeasured.

A microbenchmark separated parsing from the process boundary. One native amd64 run measured 9.7 µs for direct parsing and 4.12 ms through the restricted subprocess. The command now reuses only validated certificate metadata when it sees byte-identical input again within the same scan. It retains at most one small successful batch, hashes the candidate bytes, and still assigns each location its own observation. A regression test verifies that byte-distinct input still requires the restricted worker. The race suite, Go vet and arm64 cross-build passed after the change.

In a 1 GiB amd64 fixture with 9,999 files and one subdirectory, 1,000 duplicate certificate candidates and four other candidates went from 5.126 s to 0.133 s CPU on one matched run. Three follow-up runs with byte-distinct certificate candidates completed with 4.619–4.749 s CPU at 1.17–1.18 cores. One earlier distinct run exited partial, which did not reproduce in those three runs. The one-core target still fails. This workload excludes live process maps and does not verify the combined peak memory gate. The preceding native arm64 workflow covers the earlier published revision.

## Bounded certificate worker and mixed benchmark

The standalone collector now reuses one restricted certificate process for up to 32 framed requests from a single scan. Other parsers still use dedicated subprocesses. Frame lengths, replies, CPU use, and request deadlines are bounded. A failed exchange is discarded and can be retried once in a fresh restricted process within the original deadline. Inputs in one batch share a parser address space, which limits per-file process separation while retaining the seccomp boundary and canonical reply validation. Malformed-frame handling, worker rotation and worker-death recovery passed regression tests.

The reproducible [mixed benchmark](../testdata/host/resource_benchmark.py) visits exactly 10,000 files totaling 1 GiB logical size, with 1,000 byte-distinct certificate inputs, four additional file candidates, and a selected process mapping libcrypto. After bounded retry, 10 unconstrained and 10 CPU-pinned stress scans completed. Unconstrained CPU ranged from 0.83 to 1.13 cores. Three strict benchmark runs pinned to one permitted Linux CPU completed in 0.296–0.363 s at 0.972–0.974 cores with a conservative aggregate RSS upper bound of 42,900 KiB. The workspace has a two-core quota and an 8 GiB memory limit. The exact 2 vCPU/4 GiB reference profile and consistent one-core performance for the default invocation remain unverified. The one-core-pinned profile passes the measured thresholds.

Native Linux arm64 [run 47624984272](https://github.com/Rockstarravo/quantumradar/actions/runs/47624984272) passed dependency verification, three shuffled race-enabled runs, Go vet and a build at `f4215026b627f35143864faf5244da7af3b0bb33`, including the worker retry changes.

## M2 source scanner

Commit `e2981724397660c3126be0b376867cc93e52a2f3` on `verify/m2-source-compose` adds the offline source scanner (`cmd/scanner`, `internal/discovery/source`). It scans one immutable Git commit, never the working tree, and skips symlinks. It reports Go standard-library imports and static calls from the Go AST, Python `hashlib`/`ssl`/`cryptography` imports and calls from a bounded Python AST helper, and Java JCA/JCE `getInstance` calls from a bounded Java parser. It also reports literal dependencies from `go.mod`, `requirements.txt`, `pyproject.toml`, Maven POM and declarative Gradle files, and recognized nginx, OpenSSH and OpenSSL config directives. Evidence separates imports, static calls, manifests and configs, and marks test paths and test-scoped dependencies. Locators are scan-scoped keyed opaque identifiers, and raw source, file names and dependency versions stay out of the report. The scanner does not run repository code, build tools or dependency resolution.

Labeled synthetic slices with 30 positives and 30 negatives each passed for Go and Python static calls, Java call syntax, five manifest formats and three config dialects. These are synthetic fixture slices, not repository-wide recall measurements.

[Run 47672826466](https://github.com/Rockstarravo/quantumradar/actions/runs/47672826466) passed on hosted Ubuntu 24.04 arm64. It built the scanner image and ran it in Compose with `network_mode: none`, a read-only root filesystem, all capabilities dropped and an unprivileged user. It scanned a nine-file synthetic commit and returned twelve expected sanitized findings with no synthetic marker, file name or version strings in the output.

2026-12-07 re-verification of the same commit on Linux amd64 passed Go vet, a shuffled test run and three shuffled race-enabled runs. Statement coverage was 70.7% for the source package and 70.0% for the scanner command. Coverage for the sandbox package reads 0.0% because its restriction test runs in a subprocess that cannot write Go coverage files.

Open items:
- Owner review of the M2 exit criteria, and of PR #2, which is still open. `main` still contains only the V1 baseline docs. M0, M1 and M2 exist only on the stacked `docs/m0-engineering-architecture` → `verify/m1-linux-arm64` → `verify/m2-source-compose` branches.
- The scanner image needs Python 3 and JDK 21 or newer at runtime for the AST helpers (the Java helper uses Java 21 APIs such as `List.getFirst`). The Compose reference image bundles both. Native test runs need JDK 21 on `PATH`.
- M3 inventory and fleet work depends on the open identity decisions: the IdP and private CA (ADR 003). No M3 code has been started.

## M3 inventory and fleet — slice 1 (collector ingestion)

The owner started M3 on 2026-12-07 and approved two ADR-003 choices. Collector certificates come from a built-in issuer that uses an operator-provided intermediate, with the root kept offline. Operator login targets Keycloak. Work is on `m3-inventory`, stacked on `verify/m2-source-compose`.

This slice implements the collector side of the managed protocol:

- **Schema** (`internal/postgres`): embedded forward-only migrations, applied under a PostgreSQL advisory lock so only one process migrates at a time. A binary refuses a database whose schema is newer than it knows. Tables cover assets, immutable scope revisions with one active revision per scope, per-scope generations, collectors, assignments, enrollments, certificates, scans, receipts, batches, artifacts, observations, jobs and audit events. Composite foreign keys keep each scan, artifact and observation on the same asset.
- **Wire contracts** (`internal/contracts`): strict JSON parsing rejects duplicate keys, unknown fields, missing nullable fields, non-integer numbers, invalid UTF-8 and trailing data. Request digests are SHA-256 over the RFC 8785 canonical form. Finalization checks that each detector's terminal counts sum to its eligible count. A `complete` outcome with unknown eligible counts, inaccessible or budget-limited units, or blocking omissions is rejected.
- **Identity** (`internal/identity`): one-use enrollment authorizations are stored only as SHA-256 digests and expire after 10 minutes. Certificate requests must have a valid self-signature and no requested extensions. Accepted keys are P-256, P-384, Ed25519 and RSA of at least 3072 bits. Certificates last 7 days, carry only client-auth usage, and get a server-chosen UUID identity (CN and `urn:uuid` URI). Every request checks the certificate's issuer and serial against stored certificate validity, revocation and collector status. Suspension takes effect immediately. Revocation is terminal and revokes every certificate the collector holds.
- **Ingestion** (`internal/inventory`, `internal/httpapi`): enrollment runs on a TLS 1.3 server-authenticated listener and returns the same generic rejection for every authorization failure. Heartbeat, scan start, batch and finalize run on a TLS 1.3 listener that requires client certificates. Scan start requires an active assignment, an asset kind matching the source, and the active scope revision. It assigns a monotonic generation per asset and scope. An identical retry, judged by operation identity and canonical digest, is replayed. Different content under the same identity returns 409. Batches carry at most 500 observations, which must match the scan source. Finalize requires contiguous batches and, for a `complete` outcome, coverage for every detector in the scope. It seals the scan and enqueues a `project_scan` job in the same transaction. Scans owned by other collectors read as not found. Open scans expire after 7 days and then refuse late input. Bodies are capped at 1 MiB with identity encoding, and error bodies are `{code, requestId}` only.
- **Server** (`cmd/server`): `serve` runs both listeners with timeouts and an hourly open-scan expiry. `admin` commands register assets, record scope revisions, create enrollments and set collector status as the audited `local_admin` principal, until the operator API exists.

Verification on 2026-12-07, Linux amd64, against PostgreSQL 16.15:
- `go mod verify`, `go vet ./...` and three shuffled race-enabled runs of the whole repository passed.
- Statement coverage: contracts 87.9%, identity 83.5%, inventory 82.4%, httpapi 89.8%, postgres 74.5%, server command 55.8%.
- Tests cover concurrent enrollment consuming an authorization exactly once, concurrent migration leaders, concurrent scan starts getting distinct monotonic generations, revocation of a live mTLS client, a client certificate from a foreign CA, and error envelopes that never echo request content.
- A binary smoke test with an OpenSSL-generated root, intermediate and server certificate passed with `curl`: enrollment, reuse rejection, start, batch, finalize and replay, plus rejection of a client without a certificate.
- The [inventory workflow](../.github/workflows/inventory-postgres.yml) runs the same suite against a `postgres:16` service with `QR_REQUIRE_DATABASE=1`, so database tests fail rather than skip.

Not yet built or verified in M3:
- **Projection:** findings, generation-ordered reconciliation, stale and confirmed-removed states, and the worker that leases `project_scan` jobs.
- **Operator API:** Keycloak OIDC login (authorization code with PKCE), roles, and the asset, scope, enrollment, assignment, coverage, findings and audit endpoints.
- **Collector protocol gaps:** certificate renewal, declarative plans, request rate limiting (429), receipt tombstones after retention purge, and the coverage endpoint.
- **Clients:** the host collector and source scanner do not yet upload. They emit scan-scoped locators and `name@version` detector identifiers. The wire needs stable per-asset locators and separate `detector`/`detectorVersion` tokens, which the uploader must produce.
- **M3 exit criteria:** the load target (100 collectors, 1M seeded observations, 1k observations/s for 30 minutes on 4 vCPU/16 GiB with p95 ACK under 500 ms) and the zero-false-removal reconciliation tests are not started.

## M3 inventory and fleet — slice 2 (projection into findings)

Slice 1 merged to `main` through #6. Slice 2 is on `m3-projection`.

- **Durable jobs** (`internal/jobs`): workers claim jobs with `FOR UPDATE SKIP LOCKED` and a time-bounded lease. Each claim increments a fencing token. Completing or deferring a job succeeds only while the worker's token is current, inside the same transaction as the work, so a worker whose lease lapsed cannot commit anything. Failed runs back off exponentially from 5 s to at most 10 minutes. Abandoned leases count as attempts, and a job fails after 10 attempts with a bounded diagnostic code.
- **Findings** (migration `0002`): a finding is one fingerprint within an asset scope. Fingerprint v1 hashes the detector, artifact kind, stable locator, evidence type and, for multi-valued artifacts, the identity fact: library for packages, libraries and manifests; algorithm or library for config and source. It excludes observation time and mutable facts. Mutable facts form a separate digest, so a rotated key size is `changed` rather than a new finding. `first_seen` and `last_seen` use the server's sealing time, not collector clocks. Indexes on the finding side of the observation foreign keys keep future retention purges from scanning findings.
- **Projection** (`internal/inventory/projection.go`): sealed scans are applied per asset scope in strict generation order, under a row lock on a projection cursor. A scan waits while an earlier generation is still open or sealed but unprojected. Expired scans are skipped. Every sealed outcome contributes positive evidence. A finding moves to `confirmed_removed` only when three conditions hold: a `complete` `full` scan of the same scope revision did not see it, and that scan's coverage for the finding's detector was complete. Partial, failed and incremental runs, runs that do not cover the detector, and runs after a scope revision change never remove findings. A removed finding that reappears returns as `new`. Each scan is one set-based statement plus a removal update, so no per-observation round trips occur. A deferring job is rescheduled inside the projection transaction, so its predecessor always pulls it forward when it finishes. Without that, a race left successors idle for the full deferral; the concurrent-worker test caught it.
- **Staleness**: a periodic sweep marks active findings `stale` when they have not been seen within their scope's `freshnessHours` (0 disables). Because it is time based, it also covers scopes that stopped scanning. The next sighting clears it.
- **Worker** (`cmd/worker`): drains projection jobs and sleeps when idle. Every 5 minutes it expires abandoned scans and sweeps staleness. Logs carry no evidence values. Several workers can run at once.
- **CI**: the PostgreSQL workflow now also runs on pull requests to `main` and on `m3-*` branches. It uses `pull_request` with read-only permissions and no persisted credentials.

Verification on 2026-12-07, Linux amd64, PostgreSQL 16.15:
- Three shuffled race-enabled runs passed. Coverage: inventory 80.4%, jobs 77.3%, worker command 48.8%.
- Tests cover lifecycle transitions; partial, failed, incremental, uncovered-detector and scope-revision cases that must not remove findings; out-of-order sealing; successor pull-forward; expiry of an open predecessor unblocking projection; a stale lease rolling back a projection entirely; four concurrent workers converging on the same result as serial order with no clock help; and the staleness window.
- A binary smoke test ran the server and worker with `curl` uploads over mTLS. Two scans produced `new`, then `changed` and `confirmed_removed`, and both jobs finished `done`.

CI follow-up (M1 defect found on this PR): one of the two CI runs on the first push failed `TestStandaloneCryptoParsersUseIsolatedWorker`. The public-key candidate was counted `overBudget` after 4.1 s, under the 5 s parser deadline. Restricted parser workers reported outcomes as exit codes 1, 2 and 3, and 2 is also the Go runtime's exit code for panics and fatal errors. A crashed worker was therefore misreported as oversize input, a budget omission, instead of an unavailable parser that gets the existing single retry. Worker outcome codes now use 91–94, and a regression test checks how crash codes (1, 2, 66) are classified. The underlying crash did not reproduce locally: 300 direct runs of the race-instrumented worker, and test runs at 10× CPU oversubscription, all succeeded. Its cause remains unconfirmed.

Known limits:
- An open scan blocks projection for its asset scope until it is sealed or expires after 7 days. Only collectors assigned to that asset can open scans, so the delay is bounded, but an abandoned scan delays findings for that scope.
- After a scope revision change, findings from the old revision can only go `stale`, never `confirmed_removed`, until they are seen again.
- Status reflects the latest transition only. Per-finding history is the observation trail.

Remaining M3 work: Keycloak operator API, including findings and coverage reads; certificate renewal, plans and 429 limits; collector and scanner uploaders with keyed locators; and the load and zero-false-removal exit gates on the reference profile.

## M3 inventory and fleet — slice 3 (operator read API behind Keycloak)

Slice 2 merged to `main` through #7. Slice 3 is on `m3-operator-api`.

- **Token verification** (`internal/oidc`): verifies Keycloak access tokens for API automation and future login clients. Signatures are checked with keys from the configured JWKS endpoint only. Allowed algorithms are RS256, PS256, ES256 and ES384. Symmetric algorithms and `none` are never accepted. Each header algorithm is bound to the key type, and to the key's declared `alg` when present. RSA keys under 2048 bits, encryption keys, private JWKs and duplicate key IDs are dropped. Claim checks: exact `iss`, required `aud` entry, required `exp`, `nbf` and `iat` with 30 s leeway, a `sub` of at most 255 bytes, and Keycloak's `typ` = `Bearer`. The `typ` check means ID and refresh tokens cannot call the API. Tokens are capped at 8 KiB and never logged.
- **Key set fetching**: fetches go to an https URL only, with a 5 s timeout, a 256 KiB cap and no redirects. They are rate-limited to one per 10 s, whether triggered by an unknown `kid` or by an earlier failure, so forged key IDs or an issuer outage cannot amplify traffic toward Keycloak. Concurrent misses share one fetch. Lookups of known keys never wait on a fetch in progress, and a caller that disconnects does not cancel the shared fetch. During an outage, the last good key set stays in use. If keys were never loaded, requests get `503 unavailable`, not `401`.
- **Roles**: roles come from a configurable claim, default `realm_access.roles` (approved). Decided here: role names carry a configurable prefix, default `quantumradar-`, so a generic realm role such as `administrator` grants nothing. The highest QuantumRadar role wins: viewer < analyst < operator < administrator. A valid token without a QuantumRadar role gets `403`.
- **Operator HTTP API** (`internal/httpapi/operator.go`): every request, including one for an unknown route, is authenticated before routing. Exactly one `Authorization: Bearer` header is accepted. Failures return the bounded error envelope with `WWW-Authenticate`. Query strings are strict: only the parameters a route allows, each at most once. `limit` must be a canonical integer from 1 to 100. Unexpected errors are logged by request ID and returned as `503`.
- **Reads** (`internal/inventory/read.go`):
  - `GET /v1/findings` pages in (asset, scope, fingerprint) order. The cursor is an opaque, fixed-length base64url position, strictly decoded, and carries no authority.
  - `GET /v1/scans/{id}` reports state, outcome, projection time and stored coverage.
  - `GET /v1/coverage` classifies each active scope of a non-retired asset exactly once, so the classes sum to `expected`. Decided here: the class comes from the latest sealed or expired scan of the scope's current revision. A scope with no such scan, or one whose revision changed, is `unknown`. A result older than the scope's `freshnessHours` is `stale`. Otherwise an expired or `failed` scan is `failed`, and `partial` and `complete` follow the outcome. Open scans never hide the previous result. `registered` counts scopes whose asset has a collector assignment valid at the query time.
- **Server**: the `-oidc-issuer`, `-oidc-audience` and `-oidc-jwks-url` flags enable the operator listener (default `:10443`, TLS 1.2+ for operator tooling). The flags must be given together. `-oidc-ca` adds a private CA for the key set endpoint to the system roots.
- **Development Keycloak** (approved: current release, bundled in the development Compose file): `compose.yaml` profile `identity` runs Keycloak 26.8.2, pinned by digest and bound to `127.0.0.1:8843`. It imports `deploy/keycloak/quantumradar-realm.json`. The realm defines the four roles, an audience-only API client, a PKCE (S256) public login client and a service-account automation client. It enforces SSL and brute-force protection and issues 5-minute access tokens. It holds no users or secrets. The TLS key and bootstrap admin password live in git-ignored files. Without the password file, no administrator is bootstrapped. The `identity` profile leaves the existing `scanner` service unaffected.
- **Dependency**: `github.com/go-jose/go-jose/v4` v4.1.9 (Apache-2.0) parses and verifies JWS. Decided here: use this widely used library rather than hand-written JOSE code, with a strict algorithm allowlist.

Verification on 2026-12-07, Linux amd64, PostgreSQL 16.15, Keycloak 26.8.2:
- `go mod verify`, `go vet ./...` and three shuffled race-enabled runs of the whole repository passed.
- Mutation checks: each verifier, handler and coverage defence was removed in turn, and a test failed every time. Defences covered: algorithm/key binding, `typ`, `exp`, audience, role prefix, refresh rate limit, encryption-key and duplicate-`kid` filtering, RSA size floor, non-blocking lookups during a fetch, shared refresh, caller-cancellation isolation, single credential, whitespace in tokens, duplicate query parameters, the `503`-versus-`401` mapping, revision and terminal-state filters, assignment validity, retired assets, exclusive cursor and strict base64. Three gaps found this way were closed with new tests. A private JWK is also rejected by the key-type binding, so removing the explicit public-key check alone does not change the outcome.
- End to end against a real Keycloak 26.8.2 over HTTPS, with the server binary using a private CA for the key set:
  - Real tokens matched the expected claims: RS256 with `kid`, exact `iss`, `aud` containing `quantumradar-api`, `typ` `Bearer`, and roles in `realm_access.roles`.
  - A service-account token with `quantumradar-viewer` read coverage, findings and scan status.
  - No token, a tampered token, a master-realm admin token and an ID token from the same realm got `401`.
  - The same client with its role removed got `403`.
  - The Compose `identity` profile started, imported the realm, and served discovery with S256 PKCE. Its TLS key and admin password stayed untracked by git.
- `govulncheck` (v1.10.0, pinned) now runs in the PostgreSQL CI workflow on every push and pull request, so known-vulnerable reachable code fails CI. It could not run in the development session, which blocked it by permission policy. Its first CI run found 30 reachable vulnerabilities, all fixed upstream. 29 were in the Go 1.26.0 standard library, in `net/http` (including a server crash in `MaxBytesReader`, which the API uses), `crypto/tls`, `crypto/x509`, `net/url` and `net/textproto`. One was in `golang.org/x/crypto` v0.48.0. The module now requires Go 1.26.11, the fixing release, and x/crypto v0.60.0, with x/sys, x/sync and x/text updated alongside. The full race suite passed on the new toolchain.

Known limits:
- Access tokens are stateless. A removed role or disabled user keeps access until the token expires, at most 5 minutes with the bundled realm settings. Shorten the realm's access-token lifespan if needed.
- Not yet implemented: interactive browser login (authorization code with PKCE, secure HttpOnly session cookies, CSRF), operator write endpoints, the audit endpoint, per-principal `429` limits and per-asset authorization. The listed reads are available to any viewer.

Remaining M3 work: browser login session and operator write endpoints (assets, scopes, enrollments, assignments, collector status) with audit; certificate renewal, plans and 429 limits; collector and scanner uploaders with keyed locators; and the load and zero-false-removal exit gates on the reference profile.

## M3 inventory and fleet — slice 4 (operator writes and audit)

Slice 3 merged to `main` through #8. Slice 4 is on `m3-operator-writes`.

- **Endpoints**: operators (`quantumradar-operator` or higher) can now:
  - register assets and revise scopes;
  - issue and revoke enrollments;
  - change collector status, with a reason code;
  - set and end collector assignments, optionally with an expiry;
  - list collectors.

  Administrators can list the audit trail. Writes return `{resourceId, replayed}`. Repeating an identical request is a no-op reported as `replayed: true`, so clients can retry safely; different content under the same identity is `409`. Request bodies use the same strict JSON decoding as the collector protocol, capped at 64 KiB. The enrollment request must have no body. Its response carries the one-use authorization once, with `Cache-Control: no-store`.
- **Assignments**: an expiry must be in the future and is compared at the database's microsecond precision. Without that, resending the same expiry looked like a change; a test caught it. Reassigning after an assignment ended starts a new validity period. Revoked collectors and retired assets cannot be assigned. Scan starts already require an assignment valid at that time.
- **Audit**:
  - **Contents**: every event records the principal, action, target, outcome (`allowed`, `denied` or `failed`) and the HTTP request ID, which also appears in the error envelope.
  - **What is recorded**:
    - Successful writes are audited inside their own transaction.
    - A write that fails is audited separately after its transaction rolls back.
    - A role denial on a write, the collector list or the audit list is audited.
    - Decided here: denied plain reads and unauthenticated requests are not audited, so a viewer or an anonymous caller cannot flood the trail.
  - **Operator identity**: operators appear as `operator:oidc:<subject>`. Decided here: a subject that is not a bounded token, or would exceed the 96-character limit when listed, is recorded as a SHA-256 digest prefix.
  - **Migration `0003`**:
    - It moves the scan outcome out of the audit outcome (`scan.seal.<outcome>`, `allowed`) and maps `success` to `allowed`.
    - It rewrites scope targets to `asset:scope` and gives older events a fresh request ID.
    - It adds database checks on outcome and on identifier patterns, plus a reason-code column and a newest-first keyset index.
    - An upgrade test seeds events in the old format and checks the rewrite.
- **CLI**: `admin` commands now validate names as protocol tokens, as the API does. Display handles with spaces are rejected.

Verification on 2026-12-07, Linux amd64, PostgreSQL 16.15, Keycloak 26.8.2, Go 1.26.11:
- `go vet ./...` and three shuffled race-enabled runs of the whole repository passed. CI also runs `govulncheck`.
- HTTP integration tests against the real store cover:
  - role denials, audited without reaching the store;
  - replays, conflicts and strict bodies (unknown or duplicate keys, a missing key, a non-integer revision);
  - media-type and size limits, and an enrollment request with a body;
  - the assignment lifecycle and the revoked-collector conflict;
  - failed writes audited under the request ID the caller received;
  - digest principals for unusual or long subjects.
- Mutation checks: each check below was removed in turn, and a test failed every time:
  - role minimums on writes and on the audit list;
  - denial and failure auditing, and request-ID propagation;
  - the 64 KiB cap and the empty enrollment body;
  - subject digesting;
  - the enrollment asset match, revoking a consumed enrollment, past expiries and assigning a revoked collector;
  - expired assignments not counting as active, idempotent unassignment, and exclusive cursors.

  Removing subject digesting showed that the database accepted malformed principals, so the database checks were added. One test was strengthened: reassignment must reset the validity start. One flaky test was fixed: it depended on sub-microsecond rounding.
- End to end with real Keycloak tokens: an operator service account registered an asset, added a scope and issued an enrollment, and was refused the audit list. After the account was granted the administrator role, the audit list showed all four events, including the denial, under `operator:oidc:<Keycloak subject>`.

Known limits:
- No interactive browser login yet: authorization code with PKCE, session cookies and CSRF protection. API clients use bearer tokens.
- No per-principal `429` limits, no per-asset authorization and no audit retention job yet.

Remaining M3 work: browser login session; certificate renewal, plans and 429 limits; collector and scanner uploaders with keyed locators; and the load and zero-false-removal exit gates on the reference profile.

## M3 inventory and fleet — slice 5 (certificate renewal and rate limits)

Slice 4 merged to `main` through #9. Slice 5 is on `m3-renewal-limits`.

- **Renewal** (`POST /v1/collector/certificate`, migration `0004`):
  - **Proof of possession**: the collector calls over mutual TLS with its current certificate and sends a CSR for a new key. Renewal is bound to the presenting certificate, not just the collector.
  - **Window**: renewal opens at half the certificate's lifetime (3.5 days for the 7-day certificates). Earlier calls get `409 renewal_too_early`. Reusing the current key is `422 renewal_key_reused`.
  - **Retries**: once a certificate has a successor, a retry with the same new key returns the same successor; a different key is `409 renewal_key_mismatch`. The presenting row is locked, and a unique index allows one successor per certificate, so concurrent renewals issue exactly one.
  - **Overlap**: the old certificate keeps working for at most one hour after renewal. The first request made with the successor revokes the old certificate at once.
  - **Refusals**: suspended collectors get `403 collector_inactive`; revoked, expired and unknown certificates get `401`, so an expired identity must re-enroll. Revoking a collector revokes every certificate it holds, including renewed ones. Each renewal is audited as `collector.renew`; retries are not.
- **Rate limits** (`internal/ratelimit`): token buckets per key, answering `429 rate_limited` with `Retry-After` in whole seconds. Limited requests are not audited, so a flood cannot become audit writes.

  | Listener | Key | Sustained | Burst | Checked |
  |---|---|---|---|---|
  | Enrollment | source address | 1 per 5 s | 10 | before the body is read |
  | Collector | presenting certificate | 10/s | 50 | after chain verification, before any database work |
  | Operator | source address | 20/s | 100 (raised on 2026-12-27, see "Operator request limits") | before the bearer token is verified |
  | Operator | token subject | 10/s | 50 | after verification |

  - **Source address**: the connection's address only; forwarded headers are never consulted. IPv6 addresses are keyed by their `/64`, since one host commonly controls a whole `/64`.
  - **Memory**: each limiter tracks at most 10,000 keys. When it is full, fully refilled keys are swept, at most once a second; keys that still do not fit share one overflow bucket. A flood of new addresses cannot grow memory or spend the budget of addresses already tracked.
  - **Fail closed**: each handler panics at construction if its limiter is missing, so no listener can start unlimited.
  - Budgets are fixed defaults for now; they are not yet configurable.

Verification on 2026-12-07, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `go vet ./...` and shuffled race-enabled runs of the whole repository passed.
- Store tests cover the renewal window, retry and key mismatch, the overlap ending at one hour or at first successor use, a successor renewing in turn, CSR bounds (8192 accepted, 8193 rejected), suspended, revoked and expired refusals, collector revocation reaching renewed certificates, and 16 simultaneous renewals issuing one successor.
- An HTTP test renews over real mutual TLS, retries, uses the successor and is then refused with the old certificate on its open connection.
- HTTP tests check each limit, that a source over budget reaches neither token verification nor the store, that subject budgets span a subject's tokens, and that refill restores access.
- Mutation checks: each check below was removed in turn, and a test failed every time:
  - the renewal window, key reuse, key mismatch, collector status, usability check, audit, successor-use revocation and the `201` status;
  - every limiter placement and key, `Retry-After`, the missing-limiter panic, the overflow bucket, the refill cap, the sweep and its throttle, IPv4 unmapping, the `/64` prefix and the limiter lock.

  Two tests were strengthened this way: the concurrent-renewal test now releases all requests at once, and the sweep test now separates throttled from unthrottled sweeps. Removing the row lock is caught only in some runs: the unique index still keeps one successor, and the lock turns the losing requests' database errors into clean answers. Moving the overlap boundary by under a microsecond is not detectable, since the database stores microseconds.
- The server binary answered the 11th enrollment attempt from one address with `429` and `Retry-After: 5`.

Known limits:
- No interactive browser login, per-asset authorization or audit retention job yet.
- Rate-limit budgets are not configurable, and limits are per server process, not shared between replicas.

Remaining M3 work: browser login session; plans; collector and scanner uploaders with keyed locators and renewal; and the load and zero-false-removal exit gates on the reference profile.

## M3 inventory and fleet — slice 6 (browser login session)

Slice 5 merged to `main` through #10. Slice 6 is on `m3-browser-session`.

- **Flow**: the operator listener runs the login as a backend for the future UI. `GET /auth/login` redirects to Keycloak using the authorization-code flow with PKCE (`S256`). The server is a confidential client (`quantumradar-web`), and its secret is read from a file. `GET /auth/callback` exchanges the code and verifies the access token with the existing bearer verifier, so issuer, audience, expiry and roles follow one path. It then creates a session and redirects to `/`. `POST /auth/logout` ends the session, and `GET /auth/session` returns the caller's subject and role.
- **Decided here**:
  - **Login state**: the `state` value is random and single-use. It is bound to the browser by a `__Host-qr_login` cookie (SameSite=Lax, so it survives the redirect back from Keycloak). It is stored in PostgreSQL only as a SHA-256 hash, together with the PKCE verifier, for at most 10 minutes. A callback must match the cookie and the stored state, and must name the configured issuer in `iss` (RFC 9207). Provider errors, replays and any failed check all return the same `401 login_failed`.
  - **No open redirect**: login takes no parameters and always lands on `/`.
  - **Sessions**: the session is a random 256-bit token in a `__Host-qr_session` cookie (Secure, HttpOnly, SameSite=Strict). The database stores only its SHA-256 hash. A session ends after 30 minutes without use, and 8 hours after login in any case. Role changes and disabled accounts therefore take effect at the next login, or after at most 8 hours. Last-use updates are written at most once a minute. The server purges expired sessions hourly.
  - **CSRF**: a write authenticated by cookie (any method except GET and HEAD) needs both an `Origin` header equal to `-public-origin` and an `X-CSRF-Token` header. The token comes from the script-readable `__Host-qr_csrf` cookie and is checked against a stored hash. The cookie's SameSite=Strict setting is a further layer, not the defence.
  - **One credential per request**: a request with both a bearer token and a session cookie is refused. A duplicated session cookie is refused too, since it could be a planted value shadowing the real one. Bearer clients are unaffected.
  - **Accounts without a role** get no session; the attempt is audited as a denied `session.login`. Logins and logouts are audited, and failed callbacks are not, like other unauthenticated requests.
  - **Response headers**: every operator response carries `Referrer-Policy: no-referrer` (the callback URL holds the code), `X-Frame-Options: DENY` and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. The UI will need its own policy when it is served.
- **Configuration**: `-oidc-client-id`, `-oidc-client-secret-file` and `-public-origin` enable browser login, and require the verifier flags. The server refuses a secret file that is readable by group or others. The dev realm adds the `quantumradar-web` client; Keycloak generates its secret on import, and the realm file still holds none.

Verification on 2026-12-08, Linux amd64, PostgreSQL 16.15, Keycloak 26.8.2, Go 1.26.11:
- `go vet ./...` and a shuffled race-enabled run of the whole repository passed.
- Store tests cover single-use and expiring logins, idle and absolute session expiry, throttled last-use writes, audit with request IDs, purging, and database checks on malformed hashes, verifiers, subjects and roles.
- Login-client tests cover the RFC 7636 PKCE test vector, authorization parameters (the verifier never leaves the server), the token request, client authentication in the header rather than the body, status mapping, the response size cap and https-only configuration.
- HTTP tests run the whole flow against the real store with a simulated provider. They cover cookie attributes, CSRF with nine variants of missing or wrong proof, logout, a cookie plus a bearer token, duplicate cookies, and callback refusals: no cookie, another browser's state, wrong or missing issuer, provider error, replay, a code bound to another login's verifier, no role, and the provider being down.
- Mutation checks: 40 changes to the new checks were applied one at a time, and 37 were caught by a test at once. Two gaps were closed with new tests and are now caught: a provider error that also carries a code, and an oversized token response that stays valid JSON once cut. The last one, redirecting to a query parameter after login, cannot happen, because the callback already rejects unknown parameters.
- End to end with real Keycloak and Chromium: a user signed in on Keycloak's login form and got the session cookies with the attributes above; script could not read the session cookie. `GET /auth/session` returned the Keycloak subject and the operator role. A write without the CSRF token got `403 csrf_failed`, and with it `200`. Logout returned `204`, cleared both cookies and ended the session. A second login went through on Keycloak's SSO session. A cross-site page could not read the API. A Keycloak user without a QuantumRadar role got `403` and no cookies. The audit trail showed each login, the write and each logout under `operator:oidc:<subject>`, plus the denied login. The server refused a group-readable secret file.

Known limits:
- Logout ends the QuantumRadar session only, not Keycloak's SSO session.
- The UI itself is not built yet; `/` answers `404`.
- No per-asset authorization or audit retention job yet.

Remaining M3 work: the UI; plans; collector and scanner uploaders with keyed locators and renewal; and the load and zero-false-removal exit gates on the reference profile.

## M3 inventory and fleet — slice 7 (collector upload, part 1: coverage and wire form)

Slice 6 merged to `main` through #11. Owner decision on 2026-12-08: build the collector uploader next, counting coverage conservatively. Part 1 is on `m3-collector-uploader`. It prepares host scans for upload. Part 2 will add enrollment, the upload client with retries, renewal and the managed command.

- **Coverage per detector** (`internal/discovery/host`): the scanner now accounts for each file detector separately: certificates, public keys, crypto config, dpkg and ELF. Every candidate a detector receives ends in exactly one outcome: visited, unsupported (a config read only in part), rejected (unparseable), or over budget. A file that hits the budget before its detector is known counts as *unattributed*. A cancelled scan is now recorded as cancelled, not reported as an ordinary partial scan with zero counts.
- **Stable keyed locators**: `ScanWithKey` keys locators with a key the caller keeps, so a file has the same opaque locator in every scan under that key, and the server still never sees paths. The standalone command keeps a fresh random key per scan, so its locators cannot be linked between runs.
- **Wire form** (`ScanReport.Wire`): converts a report into protocol observations, coverage units, outcome and omission codes. Decided here, conservatively:
  - A file detector reports `eligible` only when the walk accounted for every file. That rules out unreadable, skipped, excluded or unattributed files, a walk budget stop, cancellation, failure, and counts that do not add up. Otherwise `eligible` is unknown, which blocks removal for that detector. Process coverage follows the same rule.
  - Exclusions count as gaps. The server cannot tell an excluded file from a deleted one, so a scan that skipped part of its root must not remove findings there. The end-to-end run in part 2 showed the risk: a scan with `-exclude etc/ssh` was first reported complete, and the server removed the sshd findings. Exclusions that should still allow removal need to become part of the server-side scope, so the server knows what was not looked at.
  - The outcome is never better than the scanner's own. A `complete` result also needs every unit known and no omission at all.
  - Config values come from the existing allowlist. `@` becomes `:` (tokens cannot carry `@`, and no allowed value contains `:`), and the directive sets the purpose: `Ciphers` is encryption, `KexAlgorithms` is key establishment, protocol versions are other.
  - Observations that would fail protocol validation are dropped and counted, and the scan becomes partial with an `unsupported` omission. Timestamps are sent in UTC, to the second.
- **Open for part 2**: process locators hash the process ID, which changes after a restart. That would read as removed and reappearing. The managed command will need a stable process identity, or will leave process targets out until it has one.

Verification on 2026-12-08, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `go vet ./...`, a shuffled race-enabled run of the whole repository and an arm64 cross-build passed.
- Mapping tests pass every result through the server's own batch and finalization decoders. They cover a complete scan of all five detectors, rejected and partially read inputs, byte and observation budgets, cancellation, unreadable, skipped or failed inputs, missing or inconsistent detector counts, process coverage, values the protocol cannot carry, and timestamps. Locator tests check stability under one key, change under another key, and distinctness across files.
- An end-to-end test runs real host scans through ingest and projection against PostgreSQL. An identical rescan keeps every finding present. A deleted file with a scan stopped early removes nothing, and neither does a scan that excludes a file. The next complete scan removes exactly that file's finding.
- Mutation checks: 34 changes were applied one at a time, and 28 were caught at once. Five gaps were closed with new tests: process gating in failed scans, the single-process boundary, the unsupported omission, per-detector budget charging and partial-config accounting, and timestamp normalization. One change is redundant by design and was not caught: the outcome check on inaccessible or budget counts, because those counts always also add a blocking omission. One test was made independent of directory order.

## M3 inventory and fleet — slice 7 (collector upload, part 2: managed collector)

Part 2 is on `m3-collector-agent`, stacked on part 1 (#12).

- **State directory** (`internal/agent`): the directory must be `0700` and owned by the collector's user. Links and files that others can read are refused. Key and certificate chain are one file, replaced atomically with fsync, so a crash never pairs a key with the wrong certificate. The locator secret is created at enrollment and kept across re-enrollment. Each asset scope gets its own locator key, derived with HMAC-SHA-256 from that secret.
- **Enrollment**: a fresh P-256 key, a CSR, and a one-use authorization read from a private file (never argv or the environment). The client accepts the answer only if the chain matches its key and names the collector ID the server returned. Existing credentials are never overwritten. An untrusted server certificate stops the exchange before any byte of the authorization is sent, and it is not retried.
- **Upload protocol**: the client sends start, then batches `0..n-1` (at most 500 observations and 900 KiB each, under the server's 1 MiB cap), then finalization. Each request is marshalled once and resent byte for byte, so a repeat after a lost answer is acknowledged as a replay. A changed body under the same scan ID gets a conflict, not a retry. Retries cover transport errors and `429`/`502`/`503`/`504`, with full-jitter backoff (1 s doubling to 60 s), `Retry-After` honoured up to 5 minutes, and 8 attempts. `401`/`403` stop at once. Redirects are not followed, and responses are capped at 256 KiB.
- **Renewal** at half-life: the next key is written to the state directory before the request. If the answer is lost, the retry presents the same key and the server returns the same successor. Once installed, the new certificate is used for new connections and the pending key is removed. A pending key equal to the current key (a crash between install and cleanup) is discarded.
- **`collector enroll` and `collector managed-scan`**: one scan of one authorized root for one assigned asset, scope and revision, then upload and a heartbeat. Diagnostics carry no paths, secrets or server text beyond a short error code.
- **Exclusions are coverage gaps** (fixed in part 1, #12): see the part 1 notes. The first end-to-end run here exposed the problem.
- Not done yet:
  - A spool. A scan interrupted before finalization is not resumed; the server expires open scans.
  - Plan delivery. The operator passes asset, scope and revision.
  - Process targets. A process ID is not a stable identity.
  - Lost enrollment answer. The authorization is spent, and an operator must issue a new one.

Verification on 2026-12-08, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `go vet ./...`, a shuffled race-enabled run of the whole repository and an arm64 cross-build passed.
- Client tests run against the real handlers and store, behind a fault layer. That layer can commit a request and then drop the answer, or answer `429`/`503` first. The tests cover:
  - a 503-observation upload surviving a dropped start, `429` with `Retry-After`, a dropped and a `503` batch, and a dropped finalization;
  - a replayed upload, and a conflict on changed content;
  - an immediate halt for a revoked collector;
  - bounded retries with exact backoff;
  - renewal with a lost answer, persistence, and use of the new certificate after the old one's overlap ends;
  - batch splitting by count and size;
  - state-directory and file permissions, links, atomic writes, locator keys, and chain-to-key and chain-to-collector binding.
- Command tests run `enroll` and `managed-scan` in process against the real server stack. They check usage refusals that echo nothing, authorization file permissions, a complete scan stored as sealed, an exclusion reported as partial with exit 1, a revoked collector exiting 3, and an untrusted server exiting 3.
- End to end with the real `server`, `worker` and `collector` binaries and PostgreSQL:
  - Enrollment worked. A second enrollment into the same state, a reused authorization, a wrong CA bundle and a group-readable authorization file were all refused.
  - Two full scans kept the same artifacts.
  - A deleted certificate was confirmed removed by the next full scan.
  - Scans with `-exclude` came back partial and removed nothing, even when the excluded directory held the deleted file.
  - A first run against a scratch issuer that expired in under 7 days got `503` from the server, which correctly refused a certificate outliving its issuer. The client retried, then exited 1.
- Mutation checks: 39 changes to the agent and command were applied one at a time. 32 were caught at first; 5 more after a new chain-binding test and stricter usage assertions. One change is not caught: removing the temp-file cleanup on a failed write, which only matters when a write fails. A redundant `chmod` was removed, because `CreateTemp` already makes the file `0600`. Two mutations of the part 1 exclusion fix were both caught.

## M3 inventory and fleet — slice 8 (plans and plan delivery)

Slice 7 merged to `main` through #12 and #13. Owner decision on 2026-12-08: plans and their delivery next. Work is on `m3-scan-plans`.

- **Plans are derived, not stored** (`inventory.ListPlans`). A collector's plans are one full scan of each active scope revision of every host asset it is currently assigned to (assignment started and not ended, asset `expected`), at most 100, most overdue first.
  - The plan ID is a version 8 UUID hashed from asset, scope and revision, so a revision keeps its ID and a new revision gets a new one.
  - `notBefore` is the revision's creation time until it has a complete full scan. After that it is that scan's sealing time plus half the freshness window. Partial and incremental scans do not postpone it, and neither do scans of an earlier revision.
  - No migration was needed.
- **Contract change**: `Plan` gains `selectorHandles` (required, 1–100 tokens), because the collector cannot otherwise tell which permitted root a plan means. `detectors` now needs at least one entry. Both are updated in `docs/api/openapi.yaml`. `DecodePlans` refuses non-arrays, more than 100 plans, duplicate plan IDs, unknown or missing fields, duplicate keys and trailing data.
- **`GET /v1/collector/plans`** on the mTLS listener uses the same certificate check, rate budget and active-collector rule as the other collector routes. A body or a query string is refused.
- **Local policy and `collector managed-run`**: the host's owner lists selector handles and their roots in a policy file that group and others cannot write.
  - A plan runs only if it is due, names exactly one handle the policy lists, and asks only for detectors this build has. Anything else is skipped with a reason, on its own output line.
  - Only the requested detectors' observations and coverage are uploaded: the scope, not the scanner, decides what is collected.
  - A refused collector stops the run at once, and a transient failure moves on to the next plan.
  - `managed-scan` now shares the same scan-and-upload path.
- Decided, not done:
  - Scopes with more than one selector are skipped until coverage can be merged across roots.
  - Policy exclusions still make scans partial. Allowing removal under exclusions would need the server to bind findings to a digest of the selector's definition, so that a changed exclusion cannot read as a deletion.
  - Skipped plans are reported locally only; the contract has no field for them yet.
- Confirmed on the real binaries: a complete scan under a new scope revision does not remove findings last seen under the previous revision. Projection already requires `last_revision` to match. The next complete scan under the same revision does remove them.

Verification on 2026-12-08, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `go vet ./...`, a shuffled race-enabled run of the whole repository and an arm64 cross-build passed.
- Store tests check plans against the real schema. They cover:
  - assignment start, end and removal;
  - other collectors' assets, repository assets and retired assets;
  - active-revision replacement and plan ID stability;
  - the `notBefore` rules: partial, incremental and earlier-revision scans do not count, and a complete full scan postpones by half the window.
  
  Every listing is also passed through the client's strict decoder.
- HTTP tests cover the route over mutual TLS, refusal without a client certificate, and refusal of a body or query string.
- Client tests cover fetching plans with a retried `503`, an immediate halt for a suspended collector, and refusal of malformed plan listings.
- Policy tests cover strict parsing, roots, handles and exclusions, file permissions and links, and every skip reason.
- Command tests run `managed-run` against the real server stack:
  - a due plan is uploaded with only the requested detector;
  - an up-to-date plan is skipped;
  - an unpermitted selector is skipped with exit 1;
  - a revoked collector exits 3;
  - a writable policy is refused;
  - a rejection in the middle of a run stops before the next plan.
- End to end with the real `server`, `worker` and `collector` binaries:
  - enroll, then `managed-run` uploaded the due plan;
  - an immediate rerun skipped it as `not_due`;
  - a new revision was due at once;
  - an unpermitted selector was skipped;
  - a world-writable policy was refused;
  - a deleted certificate was confirmed removed by the next complete scan under the same revision.
- Mutation checks: 42 changes were applied one at a time. 36 were caught at first. Five gaps were closed with new tests: assignment start, the revision filter on the last scan, the 100-plan limit (the old test hid it behind duplicate IDs), stopping mid-run on rejection, and client-side plan validation. One change is not caught: sending `Content-Type` on the bodyless `GET`, which the server ignores.

## Quality gates (CI)

Owner request on 2026-12-08: CI must cover tests, coverage, code smells, and the security and licenses of dependencies. Work is on `m3-ci-quality`.

- **New workflow `quality.yml`**:
  - `gofmt`, `go mod tidy -diff` and `go mod verify`, `go vet`, and `staticcheck` v0.8.2 with `-checks all`.
  - A license allowlist check with `go-licenses` v2.0.1.
  - New workflow `dependency-scan.yml`: OSV-Scanner v2.7.1 on every push, pull request and daily. It fails on any known vulnerability in any module, called or not, or a license outside the allowlist.
  - Owner decision on 2026-12-08: GitHub's dependency review was dropped in favour of OSV-Scanner. Dependency review needs the repository's dependency graph setting; OSV-Scanner is open source and needs no setting. OSV's servers are not reachable from the development sandbox, so the scan was tried only in CI.
- **Coverage gate** in the PostgreSQL job: statement coverage across packages against the floor in `.github/coverage-floor`. The floor starts at 83.0%; it measured 83.9% on this branch, and 84.3% once merged with slice 8. The job summary lists coverage per package. `internal/discovery/sandbox` shows 0% because its filter runs only inside the seccomp-restricted parser processes, where coverage is not recorded; its own tests exercise it there.
- **Licenses today**:
  - MIT: pgx, puddle, pgpassfile, pgservicefile.
  - Apache-2.0: go-jose. It ships no NOTICE file, so there is nothing extra to carry.
  - BSD-3-Clause: `golang.org/x/crypto`, `sys`, `sync`, `text`, and go-jose's `json` package.
  
  All are compatible with the MIT license.
- **staticcheck findings fixed** (13 under `-checks all`):
  - A test enrolled five collectors but only checked that five were listed. It now checks they are the same five. This was flagged as an unused `append` result.
  - Two error strings now start in lower case.
  - Package comments were added for `host` and `sandbox`.
  - A stale duplicate comment in `cmd/server` was removed.
- **Startup tests**: `cmd/server` went from 53.7% to 90.0%, and `cmd/worker` from 48.8% to 80.5%.
  - `serve` is now tested starting both listeners, refusing a collector without a client certificate, logging, and shutting down cleanly on cancel. It is also tested reporting a port that is already taken, and refusing bad issuer, TLS, CA and OIDC inputs.
  - The OIDC HTTP client is tested refusing untrusted servers and redirects.
  - `worker run` is tested migrating and projecting a sealed scan into a finding, then stopping on cancel, and refusing unusable databases.
- Open, not changed here:
  - The Dockerfile's base images were pinned by tag, not by digest. Closed in the next section.
  - `govulncheck` could not run in this development sandbox, which has no route to `vuln.go.dev`; it runs in CI.

## Scanner image: pinned, trimmed and scanned

Owner direction on 2026-12-08: polish before M3 is called done. Work is on `m3-image-pinning`.

- **Base images pinned by digest**: Python 3.13, Temurin 21, Go 1.26.11 (matching `go.mod`) and the final base. Each digest was resolved from Docker Hub's registry API. The Trivy image is pinned the same way.
- **Smaller final image**: Trivy on the old `buildpack-deps:bookworm-scm` image found:
  - 6 HIGH Debian vulnerabilities with fixes, among 92 HIGH and 2 CRITICAL in all;
  - 5 HIGH in pip's and setuptools' bundled packages (urllib3, msgpack, setuptools).
  
  The final stage is now `debian:trixie-slim` with only `git` installed, and the Python runtime ships without pip or ensurepip. The build applies Debian's published security updates. CI's first run of the real image found 5 fixed HIGH vulnerabilities (OpenSSL, zstd) in packages the pinned base had not yet picked up, so pinning alone is not enough. In a stand-in build, Trivy then found no vulnerabilities in the Python or Java layers.
- **Bug found and fixed**: the scanner starts Python with an empty environment, so Python cannot search `PATH` for itself. Started as plain `python3`, it guessed `/bin/python3`. Where another Python 3.13 is installed there, it loaded that Python's standard library, and `pyproject.toml` manifests failed silently: the acceptance report showed 1 failed file and a missing PyNaCl finding. The scanner now passes the absolute interpreter path it resolved. A unit test pins this, and removing the fix makes the test fail.
- **CI**: `source-compose.yml` used to run on a single verification branch, so the Dockerfile was not built for pull requests. It now runs on every push to `main` and `m3-*`, every pull request, and daily. It:
  - builds the image;
  - runs the acceptance fixture;
  - runs a Trivy image scan, failing on a fixed HIGH or CRITICAL vulnerability;
  - runs a Trivy configuration and secret scan of the repository, failing on HIGH or CRITICAL.
  
  The local configuration scan found no secrets. It found a `RUN cd` in the Dockerfile, now replaced by `WORKDIR`. Its other note, a missing `HEALTHCHECK`, does not apply to a one-shot batch container.
- **Not verified locally**: this sandbox cannot reach Debian's package mirrors, so the `apt-get install git` step and the Debian-layer Trivy result were not run here. Everything else was, using a stand-in final base (`buildpack-deps:trixie-scm`) that has git preinstalled. That stand-in is how the Python bug surfaced. CI runs the real image.

## Parser sandbox: threads in cgo builds

Found while chasing an intermittent CI failure of `TestParserRestrictions`. The failure was 1 in about 400 runs under `-race` and parallel load, and the child process died with `runtime/cgo: pthread_create failed: Operation not permitted`.

- **Cause**: the seccomp filter allowed `clone` only with the flags the Go runtime uses for a new thread. A cgo build creates threads through glibc's `pthread_create` instead. It calls `clone3`, whose flags a filter cannot read, or `clone` with three extra bookkeeping flags. Both were refused, so any thread the runtime started after restriction killed the process. Race builds always use cgo. So does the collector itself when built with plain `go build`, as the README says, because the `net` package links it.
- **Fix**:
  - `clone3` now fails with `ENOSYS`, the documented signal for glibc to fall back to `clone`;
  - `clone` is allowed when its flags are exactly a thread's once `CLONE_SETTLS`, `CLONE_PARENT_SETTID` and `CLONE_CHILD_CLEARTID` are masked off.
  
  Process creation stays refused, including a thread's flags plus `CLONE_PARENT`.
- **Tests**: the restricted child now holds 8 goroutines on their own OS threads at once, which forces new threads. It also checks the `clone3` answer and the `CLONE_PARENT` refusal. Against the old filter, the race build failed 5 of 5 runs. With the fix: 0 failures in 1,200 stressed runs.
- **Production**: a cgo-built collector scanning 117 real CA certificates completed 200 of 200 parallel runs, with the old filter and with the new one. The crash was not seen outside tests, but any parser worker that needed a new thread would have died.

## M3 inventory and fleet — slice 9 (collector spool)

Owner direction on 2026-12-08: carry on through the remaining M3 work in order and polish before calling it done. Work is on `m3-collector-spool`.

- **Spool** (`internal/agent/spool.go`): every finished managed scan is written to `<state>/spool/<scanId>/` before any of it is sent. Each entry holds:
  - the exact request bodies (start, batches, finalization);
  - `meta.json`, written last, with the scope, the spooling time and one SHA-256 per body;
  - a `next` marker for the first step not yet acknowledged.
  
  An entry is built in a hidden temporary directory and renamed into place, so a crash leaves either nothing or a whole entry. Leftover temporary directories are removed on open. Directories must be `0700` and files `0600`, owned by the collector's user, and links are refused.
- **Delivery** (`Client.Drain`): oldest first, before any new scan.
  - Before sending anything of an entry, every remaining body is checked against its digest and strictly decoded, so a damaged entry sends nothing.
  - A restart resumes at the marker. A lost or impossible marker starts over, which is safe because every resend is a replay.
  - **Discarded and reported**: any other `4xx`, `asset_not_assigned`, damage, and entries older than seven days, the server's expiry for open scans. An empty reason would read as delivered, so a `4xx` without a code is reported as `unknown`.
  - **Kept**: `5xx`, transient failures and a refused collector. Delivery stops, and the rest of the run leaves the server alone: no further delivery and no heartbeat. During an outage a run used to wait out three rounds of retries (about three minutes); it now waits one.
- **Commands**: `managed-scan` and `managed-run` take `-spool-mib` (default 256, at most 2047).
  - A scope whose earlier scan still waits is not scanned (`spooled`). Neither is any scope while the spool is at its limit (`spool_full`). A scan that would not fit is reported and not kept.
  - The last output line summarises the spool. Exit status is 1 while anything is pending or was discarded.
  - The heartbeat now sends the spool's size and the last scan delivered, never a spooled one.
- Why the digests: a locator changed by one character still parses. Delivered as part of a complete scan, it would make the real artifact look removed. The end-to-end run below showed exactly that before the digests were added.

Verification on 2026-12-08, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `gofmt`, `go vet`, `staticcheck -checks all` and `go mod tidy -diff` are clean. A shuffled race-enabled run of the whole repository passed. Coverage across packages is 84.4%, against a floor of 83.0%.
- Spool tests run against the real server stack. They cover:
  - resuming after a restart without resending acknowledged steps, and resending everything as replays when the marker is lost;
  - oldest-first delivery with identical bytes;
  - the limit refusing without storing;
  - discarding final refusals, expired entries and unassigned assets while carrying on;
  - keeping everything on rejection, server errors and transient errors;
  - refusing links, loose permissions and half-written entries;
  - discarding entries with an invalid start, an invalid batch whose digest was rewritten to match, a one-character change inside a valid locator, or too few digests, with nothing sent to the server.
- Command tests cover delivery through an outage and recovery in order, the heartbeat's `last_scan_id`, a single attempt per run while the server is down, pausing on `spooled` and `spool_full`, the backlog going first in `managed-run`, a scan that does not fit, and the `-spool-mib` bounds.
- End to end with the real `server`, `worker` and `collector` binaries:
  - with the server stopped, two scopes were scanned in separate runs and both scans were spooled with private permissions;
  - a third run skipped the waiting scope as `spooled`;
  - after a restart, `managed-run` delivered both scans oldest first and skipped both plans as `not_due`;
  - the heartbeat showed a spool size of 0 and the newer scan;
  - the worker projected findings from both scans.
  
  A batch altered on disk was first delivered and recorded as a new artifact; that is the gap the digests close. With them it was discarded as `damaged`, exit 1, and no scan or artifact reached the server.
- Mutation checks: 40 scripted changes and 11 targeted ones were applied one at a time, and all are caught. Three gaps found along the way were closed with tests:
  - the strict decoders, now shadowed by the digest check, are exercised with bodies whose digests were rewritten;
  - metadata listing too few digests;
  - deferring delivery after rejection turned out to be a no-op, so the rule was simplified to defer after any failure.
- Decided, not done: the spool trusts the state directory's owner, as the rest of the collector does. Anyone who can write it can also use the collector's key, so the digests guard against damage, not against that user.

## Review findings: assignments, signing keys, removal and projection

Owner review on 2026-12-08 raised four high-severity findings. Work is on `m3-assignment-writes`, one commit per finding.

- **Authorization: scan writes after an assignment ends.** Batches and finalizations checked only scan ownership, so a scan opened before an assignment ended stayed writable.
  - Every scan write now needs, inside its transaction, an assignment that has covered the scan without a break since it was opened, on an asset that is not retired. Otherwise it gets 403 `asset_not_assigned`.
  - The assignment and asset rows are share-locked, so a concurrent unassignment waits for the write or is seen by it.
  - A later assignment does not revive the scan. Exact replays of steps already accepted are still answered.
- **Authentication: withdrawn OIDC signing keys stayed trusted.** A key ID found in the cache never caused a refresh.
  - A key set is now trusted for at most five minutes and then refetched (still at most once per ten seconds), so a withdrawn key stops verifying within five minutes.
  - If Keycloak cannot be reached, the last good set serves for at most an hour after it was fetched; after that, requests get `503`.
  - A known key in a stale set does not wait behind a fetch already in flight, within that hour.
- **Evidence integrity: removal from incomplete or incompatible coverage.** Skipped and unsupported eligible units counted as complete coverage, and removal matched the detector by name only.
  - The server now confirms a removal only when the detector's eligible count is known and every eligible unit was visited.
  - It also requires the coverage unit's detector version to equal the version of the finding's last observation.
  - A finding from another version is never confirmed removed by that run; it goes stale by freshness instead. The host collector already marks any unsupported file as a partial run, so complete runs keep removing as before.
- **Availability: one failed projection stalled its scope.** A scan whose projection job used its last attempt stayed sealed and unapplied, and later generations deferred behind it forever.
  - Such a predecessor is now passed over like an expired scan: it is never applied, and a later complete scan still decides removals from its own coverage.
  - It is visible: the worker logs its scan ID, `GET /v1/scans/{scanId}` gains `projection` (`pending`, `projected` or `failed`), and `GET /v1/coverage` gains `projectionFailed`. Both are documented in the OpenAPI file.
  - `server admin retry-projection -scan UUID` queues it again, audited. If successors were applied meanwhile, it is kept as late input and does not rewrite newer state.

Verification on 2026-12-08, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `gofmt`, `go vet` and `staticcheck -checks all` are clean. A shuffled race-enabled run of the whole repository passed. Coverage across packages is 84.6%, against a floor of 83.0%.
- New tests:
  - assignment expiry and unassignment during an open scan, with no revival by a later assignment, an extension that does not interrupt, and replays still answered;
  - an unassignment held open in another transaction, which the write waits for and then honours;
  - a retired asset;
  - a key withdrawn at the issuer while tokens keep naming it;
  - the outage limit and recovery;
  - stale keys and fetches in flight;
  - skipped, unsupported and other-version coverage that must not remove, and compatible coverage that must;
  - a projection exhausted through the queue, and a poison scan that fails for real, after which successors are applied correctly; then retry as late input, retry before successors, and the audit record;
  - the worker's log line, which names the scan and not the cause;
  - the admin command.
- Mutation checks: 25 targeted changes were applied one at a time; 24 are caught. Three gaps were closed with tests along the way: waiting behind a fetch in flight, the stale limit while a fetch is in flight, and a re-check that saves a duplicate fetch. The one survivor was an equivalent condition in the failed-projection count, and it was removed.
- Not run end to end with the real binaries: each fix is in server-side logic that the store, verifier and command tests exercise against the real PostgreSQL schema.

## M3 exit gate: zero false removals

Owner direction on 2026-12-08: continue with the remaining M3 work. This slice covers the gate's correctness half: zero false removals across partial, late and failed runs, zero duplicate observations after retries, and forced worker recovery. Work is on `m3-exit-gate-removals`. The server is unchanged; the slice adds a test and a small refactor of the projection test helpers.

- **`TestZeroFalseRemovals`** drives the real store and projection against PostgreSQL through seeded random histories of 120 steps.
  - The host's certificates appear, disappear and rotate.
  - Scans are complete, partial, failed, incremental, skipped, unsupported, or run by another detector version. They start and seal out of order, are abandoned until they expire, and have their uploads and finalizations replayed.
  - Some are corrupted after sealing, so their projection fails for good; an operator later repairs and retries them. Scope revisions change, and workers crash while holding a lease.
- **What it checks**:
  - After every projection pass: each confirmed removal names a complete full scan, of the scope revision and detector version that last saw the finding, whose host really lacked the certificate; and no finding's last-seen generation ever moves backwards.
  - At the end: projection finishes without operator help, so failed scans hold nothing back; every scan owed an in-order projection got one; replays stored no observation twice; and one more complete scan brings findings in line with the host.
  - The test also fails if its histories never remove anything, or never exercise one of the hazards above.
- **Scale**: 20 histories by default, in about 15 seconds with the race detector. `QR_REMOVAL_GATE_RUNS` sets more, and `QR_REMOVAL_GATE_SEED` replays one history.
- Not covered here: the load half of the gate (100 collectors, 1M seeded observations, 1k observations/s for 30 minutes on the reference profile) is still open. Revoked and cross-asset identities are covered by the existing store and HTTP tests rather than by this test.

Verification on 2026-12-08, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `gofmt`, `go vet` and `staticcheck -checks all` are clean. A shuffled race-enabled run of the whole repository passed. Coverage across packages is 84.7%, against a floor of 83.0%.
- 500 histories passed in 271 seconds, with no false removal. At their peaks the histories held 1,107 confirmed removals between them, each checked after every pass. They also included 4,207 scans sealed while an older one was still open, 14,678 replayed requests, 1,715 expired scans, 1,244 projections that failed for good and were retried, 1,162 scope revisions and 393 worker crashes.
- Mutation checks: 13 changes to the projection rules were applied one at a time, and 12 are caught. They broke the coverage, outcome, mode, revision, version and same-generation conditions; applied late input; ignored open, sealed or failed predecessors; disabled removal; and stopped removed findings from returning. The survivor accepted coverage with an unknown eligible count. It is equivalent: the wire contract already refuses a complete outcome without one.

## M3 exit gate: load

Owner direction on 2026-12-08: continue with the remaining M3 work. This slice covers the gate's load half: 100 collectors, 1M seeded observations and 1k observations/s sustained for 30 minutes, with p95 ingest acknowledgement under 500 ms and p95 projection lag under 60 s. Work is on `m3-exit-gate-load`. The server is unchanged.

- **`loadgen`** (`cmd/loadgen`, `internal/loadgen`) is a lab tool, built by no image:
  - `pki` writes a throwaway root, collector issuer and localhost server identity.
  - `prepare` registers one host asset and scope per collector and enrolls each collector through the real enrollment listener. It can be run again and keeps the fleet.
  - `run` uses the real agent client over mutual TLS. It first uploads unmeasured scans until the database holds the seed count, and waits for projection to catch up. It then drives the target rate for the window: each collector starts a complete full scan on a fixed schedule from a random offset, and its certificates churn between scans (2% replaced and 1% rotated by default), so projection adds, changes and removes findings.
- **Measurement**:
  - Acknowledgement latency is timed per request attempt on the client, through a new `agent.Client.Observe` hook.
  - Projection lag is read from the database as `projected_at − sealed_at` for every scan in the window, so the server and worker should share a clock.
  - Every acknowledged observation must be stored exactly once.
  - The rate counts every scan that started inside the window. No scan starts after it, so a server that cannot keep up shows as a shortfall rather than a longer run.
  - The report is JSON, and the command exits 1 if any threshold is missed.
- **`scripts/load/lab-run.sh WORKDIR`** builds the three binaries, starts the server and worker against the dedicated database in `QR_DATABASE_URL`, then prepares and runs. It never creates or drops databases. Enrolling 100 collectors takes about 7.5 minutes, because the enrollment listener allows one every 5 s per source address after a burst of 10.

Verification on 2026-12-08, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `gofmt`, `go vet` and `staticcheck -checks all` are clean. A shuffled race-enabled run of the whole repository passed. Coverage across packages is 84.4%, against a floor of 83.0%.
- New tests:
  - prepare and run against the real enrollment and collector listeners with a projection worker; the run passes the gate, and findings were added and removed;
  - without a worker, the run fails the gate on unprojected scans instead of hanging;
  - each threshold failing on its own;
  - nearest-rank percentiles;
  - scan validity and churn;
  - the lab PKI working as issuer and server identity;
  - command-line errors;
  - the agent observer seeing every attempt, including lost answers and throttling.
- **The full gate profile passed on this container: 4 vCPUs (Xeon, 2.3 GHz), 15 GiB of memory, PostgreSQL with default settings** (128 MB shared buffers, synchronous commit on). The server, worker, PostgreSQL and the load generator all shared that one host, with one worker and a server pool of 20 connections.
  - 100 collectors; 1,049,500 observations seeded in about 90 s before measuring.
  - 30-minute window at 1,000 observations/s: 3,600 scans of 500 observations, all uploaded, and 1,000.0 observations/s achieved with no late starts.
  - Acknowledgement over 10,800 requests, all `200`: p50 2.9 ms, **p95 41.0 ms**, p99 48.8 ms, max 286 ms. Batches of 500 observations: p95 45.9 ms.
  - Projection lag over all 3,600 scans: p50 105 ms, **p95 195 ms**, p99 202 ms, max 303 ms.
  - 1,800,000 observations stored for 1,800,000 acknowledged: no duplicates. No errors in the server or worker logs.
  - The database ended at 2.85M observations, 105,567 findings (55,567 confirmed removed) and 1.2 GB.
- This is a cloud container, not dedicated reference hardware with a known SSD. The margins are wide, about 12× on acknowledgement and 300× on lag, but the gate should be confirmed on the reference machine with `scripts/load/lab-run.sh` before M3 is called done.
- Not covered by this run: collectors spread over many hosts and networks, and runs longer than 30 minutes, where retention and vacuum would start to matter.

## M3 multi-selector scopes

Owner direction on 2026-12-08: continue with the remaining M3 work. Work is on `m3-multi-selector-scopes`. Only the collector changes; the server already plans every handle a scope names.

- **Resolving a plan** (`agent.Policy.Resolve`): every handle the plan names must be in the local policy, or the plan is skipped as `selector_not_permitted`. A scope is scanned whole or not at all, because a scan of some of its roots cannot show that the rest are unchanged.
  - Roots that are the same directory, or lie one inside another, are skipped as `overlapping_selectors`. This is checked on the paths as written and, where they resolve, through symbolic links. Otherwise the same file would be counted twice.
  - The skip reason `multiple_selectors_unsupported` is gone.
- **Scanning** (`scanRoots`): each root is walked with its own exclusions. All roots share the scan's 5-minute limit and its 10,000-observation budget. A root left without budget is reported as an unknown, budget-limited part, so the scope cannot read as complete.
- **Locators**: with several roots, each root's locator key is HMAC-SHA-256 of the scope's key over the handle, because the same relative path under two roots is two files. With one root the key is unchanged, so existing single-selector findings keep their identity. Moving a scope from one handle to several needs a new revision, and projection already refuses to confirm removals across revisions.
- **Merging** (`host.MergeWire`): observations and drops add up. A detector's counts add up, and its eligible count is known only if every root reported it known, from the same detector version. The outcome is the worst of the roots. Omissions are the union, and the scan is partial whenever any root would be.

Verification on 2026-12-09, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `gofmt`, `go vet` and `staticcheck -checks all` are clean. A shuffled race-enabled run of the whole repository passed.
- New tests:
  - End to end against the real server and database: two roots each holding `ca.pem` give one complete scan, with eligible 2 and two findings. When the file leaves one root, the next complete scan confirms only that finding removed and keeps both locators stable. Overlapping roots are skipped.
  - The policy cases: several handles, one unpermitted handle, no handle, and equal, nested, symlinked, sibling and disjoint roots.
  - Merge rules for unknown counts, version mismatches, missing detectors, outcomes, drops, budget units and the union of omissions.
  - The shared budget, which leaves a second root unknown.
  - Selector key derivation.
- One bug was found and fixed while testing: the placeholder for a root left without budget reported coverage for every detector, not only the scope's. The server would have refused that finalization.
- Mutation checks: 12 changes were applied one at a time, and all are caught. They removed the per-handle key, budget sharing, the unscanned-root placeholder, the unknown-count, version and missing-detector rules, worst-outcome merging, drop and budget-unit handling, both overlap checks, and the refusal of an unpermitted handle.

## M3 scanner upload

Owner direction on 2026-12-08: continue with the remaining M3 work. Work is on `m3-scanner-upload`. The scanner stays offline; the collector uploads its reports.

- **Stable locators**: the scanner keyed locators with a random key per scan, so every upload would have made each finding look removed and found again. It now takes `-locator-key FILE`, a 32-byte hex key in a file only its owner can read. `collector source-key` writes that key for one asset scope. It is HMAC-SHA-256 of the scope's locator key over the label `qr-source-locator-v1`, so the scanner never holds the key that blinds host paths. The report names the key by an HMAC-derived identifier (`locatorKeyId`), never the key itself. Without a key the scanner behaves as before.
- **Report schema 2** (additive): `locatorKeyId`, `startedAt`, `finishedAt`, `cancelled`, and per-detector `coverage` (eligible, inspected, skipped, failed, incomplete). The report's totals are now the sum of the per-detector counts, so the two cannot disagree.
- **Wire mapping** (`source.Report.Wire`):
  - **Outcome and coverage**: the outcome is never better than the report's. A detector's eligible count is known only for a scan that ran to its end and accounted for every eligible file.
  - **Omissions**: skipped files are reported as `budget`; failed and partly parsed files as `unsupported`.
  - **Evidence types and confidence**:
    - imports are `static_import` with medium confidence;
    - calls are `static_call` with high confidence;
    - manifest entries are `manifest` with high confidence;
    - configuration values are `configured`, with the same purpose and `@` substitution as on hosts;
    - anything in test code is `test` with low confidence.
  - **Other fields**: observations carry the report's finish time, so converting a report twice gives the same scan.
- **Contract change**: `library` now also accepts slash-separated module paths such as `golang.org/x/crypto`, the one allowlisted Go library. It never accepts a leading or trailing slash or an empty segment, and stays at most 96 characters. Before this change every `go.mod` finding would have been dropped and the scan made partial. All other tokens are unchanged, and older collectors are unaffected.
- **`collector source-upload`** refuses, before spooling, anything that is not a strict schema-2 report, is keyed for another scope, has implausible times (finish before start, or more than 5 minutes ahead), or would fail the server's own start or finalization validation. The scan's identifier is derived from the scope key, the revision and the report bytes. Uploading the same report twice is therefore one scan, which the server acknowledges as a replay. The delivery path (renewal, spool, drain, refusal of a still-spooled scope, heartbeat) is shared with `managed-scan` and unchanged.

Verification on 2026-12-09, Linux amd64, PostgreSQL 16.15, Go 1.26.11:
- `gofmt`, `go vet` and `staticcheck -checks all` are clean. A shuffled race-enabled run of the whole repository passed. Coverage is 85.2% against the 83.0% floor.
- New tests:
  - **End to end** against the real server and database:
    - a keyed report of a repository asset uploads as one complete `git` scan with its commit;
    - the same report uploaded again is the same scan, with no second scan stored;
    - after a file is deleted in a new commit, the next complete scan confirms only that file's finding removed, and the other findings keep their identity;
    - unkeyed, foreign-keyed and missing reports are refused, and nothing is stored for them;
    - no path appears in the output.
  - `source-key` writes a `0600` file and never overwrites one. The key is stable, differs per scope, and differs from the scope's host locator key.
  - Report checks: schema, key, commit, times, unknown fields, trailing data.
  - Wire rules: evidence mapping, unknown and inconsistent counts, missing or unnamed detectors, cancellation, failure, drops, invalid locators, and a parse failure.
  - The scanner's key-file checks: permissions, length, encoding, and directories.
- Bugs found and fixed while testing:
  - The `library` token rejected Go module paths (above).
  - The scanner's report totals and outcome could disagree with its per-detector counts.
- Mutation checks: 23 changes were applied one at a time.
  - 20 are caught.
  - Two survive, and both are equivalent:
    - Removing the derivation label still gives a key distinct from the scope's.
    - Removing the per-unit downgrade to partial changes nothing, because a skipped or failed file always also adds an omission that forces partial.
  - One survivor exposed the totals bug above. Its code is gone, because the totals are now derived from the per-detector counts.
  - Not exercised by a test: files skipped at the scanner's own limits (10,000 files, 64 MiB). The same outcome rule handles them as failed files, which are tested.

## M3 console, slice 1 (read-only)

Owner direction on 2026-12-08: continue with the remaining M3 work. Work is on `m3-console-ui`. The baseline names React for the UI.

- **What it shows**: coverage, findings, scan status and, for operators, collectors.
  - It uses only the existing operator reads; the API is unchanged.
  - Coverage is shown against expected scopes, with the note that coverage is not detection recall.
  - Findings and collectors are paged with the server's keyset cursors.
  - A scan ID is checked to be a UUID before any request.
  - Sections a role cannot read are not offered, and the server still enforces roles.
  - A refused request shows only its code and request ID.
- **Serving** (`-web-root`, which needs browser login): the operator listener serves `/`, which is `index.html`, and regular files directly under `/assets/` that have a known type. They are served before authentication, because they hold no data. Everything else, `/v1/` and `/auth/` included, behaves as before.
  - The page gets its own policy: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`.
  - Every operator response now carries `X-Content-Type-Options: nosniff`.
  - Routing uses the URL fragment, so the server needs no page routes.
- **Dependencies, decided here**:
  - **Runtime**: React 19 and React DOM only.
  - **Build and test**: TypeScript, Vite 7, Vitest 4, happy-dom and Testing Library. All are pinned exactly in `web/package-lock.json`, 143 packages in all.
  - **Licenses**: every package is MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause or ISC. This took three choices:
    - Vite 7, not Vite 8, because Vite 8 pulls in `lightningcss`, which is MPL-2.0.
    - No React plugin, because it pulls in Babel and `caniuse-lite`, which is CC-BY-4.0. esbuild compiles the TSX directly.
    - happy-dom, not jsdom, because jsdom pulls in `lru-cache`, which is BlueOak-1.0.0.
  - **Supply chain**: CI installs with `npm ci --ignore-scripts`, so no package's install script runs.
  - **License override**: OSV-Scanner reported `rollup` 4.70.1, a Vite dependency, as UNKNOWN, because its license source had not indexed that version yet. The package declares MIT in its `package.json` and ships an MIT `LICENSE.md`. `web/osv-scanner.toml` overrides the license to MIT for that exact version only, with the reason recorded; any other version is checked as usual.
  - **Tooling note**: npm 10 fails to resolve Vitest 4's optional peer dependencies when creating a lockfile. The lockfile was created with npm 11. `npm ci` with npm 10 installs from it correctly.

Verification on 2026-12-09, Linux amd64, Go 1.26.11, Node 22:
- `gofmt`, `go vet` and `staticcheck -checks all` are clean. A shuffled race-enabled run of the whole repository passed.
- **Console tests** (11):
  - sign-in when there is no session;
  - coverage percentages against expected scopes;
  - the projection-failure alert;
  - role-gated sections;
  - paging forward and back with the server's cursor;
  - refusal of a non-UUID scan ID, with no request sent;
  - unknown eligible counts shown as unknown;
  - logout carrying the CSRF token;
  - error text with request IDs;
  - retry;
  - CSRF cookie parsing;
  - network failure.
- **Bug found and fixed**: "Try again" did nothing, because the loader hook memoized the fetch function itself, not the attempt.
- **Server tests**:
  - the page's policy and headers;
  - asset types and caching;
  - `HEAD`;
  - refusal of other paths: unknown types, hidden files, subdirectories, files outside `assets/`, traversal, double slashes, query strings, directories and oversized files;
  - writes and API routes still needing credentials;
  - the console being off without assets;
  - `-web-root` validation.
- **Browser check**: the production build was loaded in Chromium under the exact policy, against a mock API, for each section. There were no policy violations and no console errors. A CI step fails the build if the page ever holds inline script, inline style or `data:` URLs.
- **Mutation checks**: 12 changes to the file server and headers. 10 are caught, and the two survivors are equivalent:
  - The size bound is checked again after reading.
  - Reading a directory fails anyway.
- **Not yet done**:
  - An end-to-end run against Keycloak in a browser. The login flow itself is covered by the slice 6 tests.
  - Finding details (detector, algorithm, library, evidence). The findings read model does not return them yet.
  - Operator writes from the console.

Remaining M3 work: richer console views (finding details and fleet management) on top of new read endpoints; and confirming the load gate on the reference hardware.

## M3 finding details

Owner direction on 2026-12-08: continue with the remaining M3 work. Work is on `m3-finding-details`.

- **Gap**: the `finding` table already kept the detector, evidence type and identity, and each finding points at its latest observation. `GET /v1/findings` returned none of it, so the console could show only fingerprints.
- **Read model**: `GET /v1/findings` now returns, for each finding:
  - `detector`, `evidenceType`, `artifactKind`, `identity` and `firstSeen`;
  - `evidence`, the sanitized facts of the latest observation: detector version, source, confidence, line, algorithm, purpose, key size, curve, library, library version and observation time.
- **Why it adds no risk**: the facts come from the observation as validated on upload. The opaque locator is not repeated. The query is one join on the artifact and a left join on the observation, and the keyset order is unchanged. When retention has removed the observation, `evidence` is `null` and the finding is still listed.
- **OpenAPI**: `Finding` has the new required fields, and a new `FindingEvidence` schema allows no extra properties.
- **Console**: the findings table shows artifact kind, detector and identity, a one-line summary of the evidence (for example `RSA · 2048-bit · crypto/rsa · high confidence · line 42`), and first and last seen. A finding whose observation is gone says "no longer kept".
- **Tests**:
  - The store test checks the details of a certificate finding, a package finding whose identity is its library, and a finding whose observation was removed and whose first and last sightings differ.
  - The console has 12 tests, now covering the new columns, the missing-evidence case and the evidence summary. A size or line of 0 is still shown.
- **Mutation checks**: 10 changes to the query, the scan and the console view. All 10 are caught, after two gaps they found were fixed: no test had told first seen apart from last seen, either in the store or in the table.
- **Not yet done**: fleet management from the console. The operator write endpoints exist.

Remaining M3 work: fleet management in the console; and confirming the load gate on the reference hardware.

## M3 asset list

Work is on `m3-console-fleet`. It is the first of two parts of fleet management in the console.

- **Gap**: operators could register assets, revise scopes and assign collectors, but nothing listed assets or scopes. The console had nothing to show or edit.
- **Endpoint**: `GET /v1/assets`, for `quantumradar-operator` and higher, paged by asset ID like `GET /v1/collectors`. A denied call is audited as `asset.list`, like the other operator reads. Each asset carries:
  - its fields as registered, status, and when it was created and retired;
  - its active scope revisions, in scope ID order;
  - the collectors whose assignment is in force (no end, or an end in the future), in collector ID order. Ended and expired assignments are left out.
- **Bound**: at most 100 scopes and 100 collectors per asset. `scopesTruncated` and `collectorsTruncated` say when more exist, so nothing is dropped silently. One page is read in a single read-only, repeatable-read transaction, so the assets and their lists agree.
- **Tests**: the store test covers paging, the active revision only, ended and expired assignments, the bound with its flags, bad cursors and limits, and an empty last page. The API test covers the role check, the audited denial, the response and bad paging arguments.
- **Mutation checks**: 17 changes to the query, the bounds, the flags and the role check. 15 are caught. The two survivors are equivalent:
  - Reading a few more rows from the database than the bound: the Go loop still cuts the list at 100.
  - Skipping the early return for an empty page: the two child queries then find nothing.
  - The checks found three gaps, now fixed: a retired asset was not tested; the test held too few rows for the database-side cut to matter; and nothing checked that the kept entries are the lowest IDs.
- **Next**: the console part. Forms for registering assets, revising scopes, issuing and revoking enrollments, assigning collectors and changing collector status. Each will send the CSRF token the server already requires.

## M3 console fleet management

Work is on `m3-console-fleet-ui`. It is the second part of fleet management in the console, built on `GET /v1/assets`.

- **Fleet section** (operators and higher): lists assets with their scopes and assigned collectors, and says when a list was cut off. Each asset can be managed in a panel:
  - register an asset;
  - add a scope, or revise one with the next revision prefilled;
  - assign a collector with an optional end, or end an assignment;
  - issue an enrollment, then hide it or revoke it.
- **Collectors section**: change a collector's status, with a reason code for the audit log. Revoking is final, since the server refuses later changes and revokes the certificates, so it needs a ticked confirmation. A revoked collector offers no change.
- **Safety in the page**:
  - Every write goes through one helper that sends the CSRF token; the browser adds the origin the server checks.
  - A write in flight blocks a second one, so a double click or a repeated Enter sends one request.
  - Registering an asset or adding a scope keeps one ID until it succeeds, so sending again after a lost answer is a replay, not a duplicate.
  - The page checks token syntax, list sizes, ranges, collector IDs and future end times before sending. The server checks everything again.
  - An enrollment authorization lives only in memory: it is not stored, and it disappears when hidden, revoked or closed. Server responses are `no-store`.
  - A refused write shows its code and request ID, and a CSRF failure says to reload or sign in again.
- **Accessibility**: each field has a real label, and hints are linked with `aria-describedby`.
- **Tests**: 18 console tests in all, covering:
  - the role gate;
  - validation before sending;
  - exact methods, paths, bodies and headers (no `Content-Type` on bodiless writes);
  - one request per double submission;
  - stable and fresh IDs;
  - the next-revision prefill and the panel refresh;
  - lowercased collector IDs and future-only ends;
  - showing, hiding and revoking an authorization;
  - the revoke confirmation, which is reset when the choice changes;
  - error messages.
- **Mutation checks**: 18 changes to the write helper, validation, guards and forms. All are caught, after four gaps they found were fixed: the double-submit guard, a fresh ID after success, the panel refresh, and empty handles.
- **Go 1.26.12**: on this PR's first CI run, `govulncheck` reported three new advisories in the Go 1.26.11 standard library's `net/http`: GO-2026-7049, GO-2026-7051 and GO-2026-7052. Each is reachable through the collector's HTTP client or the OIDC code exchange, and each is fixed in Go 1.26.12. The advisories are newer than main's last run, so main would fail the same check. `go.mod` now requires 1.26.12, and the Dockerfile's build image is `golang:1.26.12-alpine`, pinned by the digest Docker Hub's registry API returns. The registry lookup gave back the old pin's digest for 1.26.11, which confirms the method. The full race suite, vet, staticcheck and the coverage gate (85.4%) pass on 1.26.12.
- **Browser check**: the production build was driven in Chromium under the server's exact policy, against a mock API. Both new screens worked with no policy violations or errors. The page still holds no inline script, inline style or `data:` URLs.

Remaining M3 work: confirming the load gate on the reference hardware.

## UX review, item 1: quickstart

Owner direction on 2026-12-11: a UX review of the console and setup, to be fixed in order. Item 1 says setup took about 15 manual steps before the first finding. Work is on `ux-quickstart`.

- **One command**: `docker compose up -d` starts the whole stack: PostgreSQL 16, the server with the console, a worker, Keycloak 26.8.2 and a demo collector. The `seed` step prints where to sign in. Before this change, Compose ran only the scanner and, behind a profile, Keycloak. The scanner now sits behind the `source` profile, and its workflow uses that profile.
- **`server init -dir DIR`** writes a development configuration:
  - a TLS root (`public/ca.pem`) and certificates for the server and Keycloak, with `-host` for more names;
  - an offline collector root and the intermediate that issues collector certificates;
  - the database password and URL, the console's client secret and, with `-realm`, a rendered realm.
  - The realm gets the web client's secret, its redirect URI and an `admin` user with the administrator role. The user's generated password is temporary, and Keycloak's update-password action forces a new one at the first sign-in.
  - Both roots' private keys are discarded once used, so a leaked volume cannot mint certificates.
  - Secrets are `0600` and directories `0700`. Init never overwrites: an initialized directory is left alone, and a directory with other files is refused.
- **Least privilege in Compose**:
  - A one-shot `init` container, with only `CAP_CHOWN`, gives each service its own files: server and worker own `server/`, Keycloak owns `keycloak/`, PostgreSQL owns `postgres/`. Every other service mounts the volume read-only.
  - QuantumRadar containers are read-only, drop all capabilities, run as UID 65532 with `no-new-privileges`, and publish ports on 127.0.0.1 only.
  - The demo enrollment authorization goes from the seed step to the demo collector through a private volume, never through a log.
- **Server changes**:
  - `-oidc-token-url`: the server reaches Keycloak at `keycloak:8843` while browsers and the token issuer use `localhost:8843`. It must be an https URL without credentials, query or fragment.
  - `QR_DATABASE_URL_FILE` (server and worker): keeps the database password off command lines and out of the environment. The file must not be readable by group or others.
- **Image**: a `server` Dockerfile target, which `compose.yaml` uses for every QuantumRadar service. It builds the console from the lockfile with `npm ci --ignore-scripts`, then `server`, `worker` and `collector`. Its base is the same digest-pinned Debian as the scanner, with security updates applied. The Node build image is pinned by digest, as is the PostgreSQL image in Compose.
- **Collector install**: `deploy/collector/install.sh` takes the server, the CA, an authorization file, and either a release version or a binary with its SHA-256. It does the following:
  - verifies the checksum before installing anything;
  - creates a system user and a `0700` state directory, and writes `policy.json` from `--selector handle=root`;
  - enrolls once, as that user, without the authorization on any command line;
  - installs a hardened systemd service and a 15-minute timer: strict system protection, no new privileges, restricted address families, CPU and memory limits.
  - Reading root-only files is opt-in (`--read-all`, `CAP_DAC_READ_SEARCH`). Without it, the service has no capabilities.
- **Releases**: on a `vX.Y.Z` tag, images are built for amd64 and arm64 on native runners, Trivy-scanned, and pushed to `ghcr.io/rockstarravo/quantumradar-server` under one tag. The binaries are published with `SHA256SUMS`, and `install.sh --version` checks downloads against that file.
- **CI** (`quickstart.yml`):
  - shellcheck on the new scripts;
  - `docker compose up` from a clean checkout;
  - `scripts/ci/quickstart_login.py`, which signs in as `admin` through Keycloak with TLS verified against the generated CA, sets the new password, returns through the code exchange at `-oidc-token-url`, and reads the demo findings;
  - a second start, which must change nothing;
  - `install.sh` on the runner under real systemd, with `systemd-analyze verify`; the service's first run must deliver a scan;
  - Trivy on the server image, also run daily.
- **Verified here**:
  - The stack was started end to end with Docker 29 and Compose 5.7. The Debian mirrors cannot be reached from this sandbox, so this local build skipped `apt-get` and copied the CA bundle from the build stage. CI builds the real Dockerfile.
  - The sign-in script passed, with one finding from the demo collector.
  - A Chromium sign-in through the console showed the forced password change.
  - `install.sh` was run in a clean Debian container: it refused a server with a port and a wrong checksum, enrolled, and wrote the policy and units. Its `managed-run` delivered a scan, and a second run did not enroll again.
  - Trivy's configuration and secret scan is clean.
- **Mutation checks**: 27 changes to `server init`, the URL file reader, the token URL wiring and the worker are all caught. Two of them first survived, and new tests now catch them: reading a named pipe as the URL file, which would wait forever, and the usage message for `-oidc-token-url` without browser login.
- **Gates**: the full race suite, vet and staticcheck pass, and coverage is 85.5% against a floor of 83.0%. actionlint passes on the new workflows, and shellcheck passes on the new scripts.
- **Open points**: the demo scan is partial, because the collector cannot read root-only files under `/etc`, as designed. Keycloak's `start-dev` also listens on plain HTTP 8080 inside the Compose network; that port is not published.

## M3 exit gate: load, confirmed by the owner

On 2026-12-11 the owner supplied a `loadgen` report from a run of the full gate profile, to confirm the gate outside the development container. The report says `"pass": true` with no failures. Each figure was checked against the thresholds in `internal/loadgen/run.go`:

| Gate | Threshold | Reported | Development container (2026-12-08) |
| --- | --- | --- | --- |
| Collectors | 100 | 100 | 100 |
| Seeded observations | at least 1M | 1,049,500 | 1,049,500 |
| Window | 30 minutes | 1,800 s | 1,800 s |
| Rate | at least 99% of 1,000/s | 1,000/s, no late starts | 1,000/s |
| Uploads | none failed | 3,600 scans, 10,800 requests, all `200` | same |
| p95 acknowledgement | under 500 ms | **59.8 ms** (p99 70.9, max 925) | 41.0 ms |
| p95 projection lag | under 60 s | **196 ms** (p99 203, max 355) | 195 ms |
| Stored exactly once | stored = acknowledged, no duplicates | 1,800,000 = 1,800,000, 0 duplicates | same |

- All 3,600 scans in the window were projected.
- The slowest acknowledgement, 925 ms, was a single batch request. The batch p99 is 80 ms, so it is an outlier, not a trend.
- The margins remain wide: about 8× on acknowledgement and 300× on projection lag.
- The report does not name the machine or the commit it ran. Add them here when known.

With this, both halves of the M3 exit gate have passed: zero false removals, and load.

## UX review additions (items 13 to 16): plan

On 2026-12-11 the owner added four items to the UX review, to be done alongside items 1 to 12:
- 13: guided installation;
- 14: security safeguards for the console;
- 15: CI stability and labels;
- 16: a staged CI/CD pipeline from commit to release.

On the same day the owner chose to start with the CI restructure. The agreed order, one pull request each:

1. CI restructure: item 15, plus item 16's naming, single required check, `Makefile` and pipeline hardening.
2. Security baseline (item 14):
   - HSTS and Permissions-Policy headers;
   - background polling that does not extend a session, and stops while the tab is hidden;
   - SECURITY.md and security.txt.
3. UX item 2, with the console's first-sign-in wizard from item 13.
4. UX items 3 and 4, with the collector's "Test connection" step. Token copy follows item 14's rules.
5. Stage 1 fast checks: golangci-lint, ESLint and Prettier, gitleaks, zizmor, hadolint, pre-commit hooks, Conventional Commit titles, the PR template and CODEOWNERS.
6. UX item 5.
7. UX item 6.
8. Stage 6: Playwright against Keycloak, axe, and a smoke load test.
9. UX items 7–8, then 9–10, then 11–12.
10. Stages 2 and 3: fuzz targets, changed-line coverage, CodeQL, Semgrep and SBOMs.
11. Item 13's terminal side: `quantumradar setup`, `doctor` with a System health page, collector uninstall, reset and upgrade, and a production mode.
12. Stages 5 and 8: GoReleaser, images for every component, reproducibility, release-please, cosign, SLSA provenance and attested SBOMs. This replaces the release workflow from the quickstart PR.
13. Stages 4 and 7, and visibility: SonarQube Cloud, Scorecard, Renovate, badges, and one PR summary comment.

**Open decisions for the owner:**
1. **Dependency Review**: the owner earlier chose OSV-Scanner instead of GitHub's dependency-review action. Item 16 lists the action again. Should it be added beside OSV-Scanner, or should OSV-Scanner stay alone? *Settled by the owner: OSV-Scanner alone; see "Decision 6" at the end.*
2. **Coverage reports**: Codecov, or a self-hosted summary?
3. **SonarQube Cloud**: if wanted, the owner signs up and adds the token.
4. **Dependency updates**: Renovate, which needs its GitHub App, or Dependabot?
5. **Linear history**: requiring it means pull requests are merged by squash or rebase, not with merge commits. A branch that falls behind `main` would then be rebased rather than merged.
6. **Install commands**: should `setup` and `doctor` be a new `quantumradar` command, separate from `server`? *Settled by the owner: yes; see "Decision 6" at the end.*

**Settings only the owner can change:**
- When this restructure merges: require only "✅ All required checks".
- Turn on private vulnerability reporting.
- Create a "release" environment that needs the owner's approval.
- Add a ruleset on `main`.

## CI restructure (item 15)

Work is on `ci-restructure`.

**Before:** five workflows ran on pushes to `main` and `m3-*` and on pull requests, so a pull request from an `m3-*` branch ran everything twice. The check names did not say what they checked: "inventory-postgres" also ran govulncheck, coverage and the builds, and "Source scanner image" also ran the repository-wide secret scan. The native arm64 job ran only on an old verify branch. Tools were downloaded at run time. The daily scans turned `main` red when a new advisory appeared.

**After:**
- **One `CI` workflow** runs once per pull request (`pull_request`, no branch filter) and once per push to `main`. It also runs for a merge queue and by hand. A newer push to the same pull request cancels the older run.
- **Stages**: CI calls one reusable workflow per stage:
  - `stage-1-checks.yml`: lint for Go, and lint for workflows and scripts;
  - `stage-2-test.yml`: Go on amd64 and on arm64, both on native runners with PostgreSQL 16 and JDK 21; the coverage floor; the collector's resource profile on arm64; the console;
  - `stage-3-security.yml`: Go vulnerabilities; dependency vulnerabilities and licenses; secrets and configuration;
  - `stage-5-build.yml`: binaries for both architectures, and the scanner image.
  - Each job is named "<stage> · <area> · <check>".
- **Single required check**: "✅ All required checks" needs every stage and passes only if all succeeded. Renaming a job no longer touches branch protection.
- **arm64**: the full test suite now runs on pull requests, on native arm64.
- **Daily vulnerability watch** runs stage 3 and the image scan on `main`, plus OSV-Scanner over the pinned tools. It opens one issue labelled `vulnerability-watch`, or comments on the open one, and closes it after a clean run. CI on `main` is never red because of it.
- **Pinned tools**: staticcheck, govulncheck, go-licenses and actionlint are pinned in `tools/go.mod`. OSV-Scanner, which needs Go 1.27, is pinned in `tools/osv/go.mod`. All are checksummed and built into `.bin/` by a shared setup action whose Go cache is keyed by the `go.sum` files. Nothing is installed with `@latest`.
- **OSV-Scanner scope**: it now scans exactly `go.mod` and `web/package-lock.json`. Before, it scanned the whole tree, so the tool modules would have been held to the license allowlist even though they are never distributed.
- **`TestZeroFalseRemovals`** fails instead of skipping without a database. It now skips with the same message as the other database tests, through a shared `pgtest.RequireDatabase`. CI still fails when the database is missing, as before.
- **Local commands**:
  - A `Makefile` provides `lint`, `test`, `cover`, `security`, `build`, `web` and `ci`, using the same scripts as CI: `scripts/ci/osv.sh`, `licenses.sh` and `console-csp.sh`.
  - `CONTRIBUTING.md` lists every check, what it does, why, and its local command, with a pipeline diagram.
- **Hardening**:
  - Every workflow has `permissions: {}`, and each job gets only `contents: read`. The watch's report job gets only `issues: write`.
  - Every job has a timeout. Actions stay pinned by SHA and images by digest.
- **Quickstart**: the quickstart pull request merged first, so its job moved into this layout as `stage-6-e2e.yml`, "6 · End to end · Quickstart", which CI calls and "✅ All required checks" needs. Its Trivy scan of the server image is also part of the daily watch. `release.yml` keeps its tag trigger, with `permissions: {}` at the top and only per-job grants.

## Security baseline (item 14, first part)

- **Headers**: every operator response, including the console's files and `security.txt`, now carries two more headers. `Strict-Transport-Security: max-age=31536000` covers the listener, which is HTTPS only. It leaves out `includeSubDomains`, because other hosts under the same domain may not be ours. A `Permissions-Policy` turns off camera, microphone, geolocation, payment, USB, serial, HID, MIDI, sensors, screen capture, fullscreen and the other unused features. Clipboard writing stays on for copy buttons.
- **Idle timeout and polling**:
  - A read sent with `QR-Background: 1` authenticates as usual but does not update the session's last use, so a console left open still signs out after 30 idle minutes.
  - The header can only shorten a session, so it needs no proof. Writes, other values and a repeated header all count as use.
  - The console's `getJSON` has a `background` option, and a new `usePoll` hook refreshes only while the tab is visible. Item 6 uses both for live views.
- **Reporting**: `SECURITY.md` at the root explains private reporting through GitHub security advisories. The server serves `/.well-known/security.txt` (RFC 9116) before authentication. Its `Expires` is 180 days ahead, computed per request, so it never goes stale on a long-running server. It names the project contact and says that problems with a deployment go to its operators.
- **Verified**:
  - Store and HTTP tests cover background reads: they leave `last_seen_at` unchanged, and the session still ends at the idle limit. Other values, two headers and writes all count as use.
  - Header tests cover the page, an asset, an API refusal and `security.txt`. The `security.txt` tests check its fields, HEAD, and refusal of other methods and queries.
  - Console tests cover the background header and polling: it pauses while hidden, refreshes once when shown, never runs two timers, stops on unmount, and stays off when disabled.
  - Mutation checks: all 22 changes to the new code were caught. One survived at first (a second timer on a repeated visibility event), and a new test now catches it.
- **Still to do from item 14**, each in the slice that adds the feature:
  - Copy buttons for enrollment tokens (item 4): no logging; clear the token after copying or after 60 seconds; never put it in a URL, a toast or storage.
  - Confirmation dialogs for every destructive action (item 11).
  - The browser end-to-end test against Keycloak (P6).
- **For the owner**: turn on private vulnerability reporting (Settings → Code security). It is off today, and SECURITY.md points reporters to it.

## UX review, item 2: guided first run

- **Home page**: the console now opens on Home instead of Coverage. Its "Get started" checklist has five steps: register a host, choose what to scan, install a collector, run the first scan, review the first findings. It shows "N of 5 steps done" and a native `<progress>` bar, so the page needs no inline styles. Only the next step has a button, and that button goes straight to where the step is done. Once every step is done, the checklist becomes "You are set up", with links to findings and coverage.
- **How steps are judged**: each step is read from the inventory, never stored.
  - A step counts as done from its own evidence, or from a later step that proves it.
  - Findings prove a scan. A finished scan (complete, partial, failed or stale) proves a scope and a collector. A scope or a collector proves a host.
  - An enrolled collector does not prove a scope, so that step stays open until a scope exists.
  - Viewers and analysts cannot list assets or collectors, so for them the checklist uses only coverage and findings. Steps they cannot do say that an operator or administrator does them. Their own next step, opening findings, keeps its button.
- **Empty states**: every empty page now says what is missing and gives a button:
  - Coverage with nothing to scan → Get started.
  - No findings → the checklist.
  - No collectors → Fleet.
  - No hosts → a button that opens the registration form in place and focuses it.
  - `#/fleet/register` opens the same form from Home.
- **Item 13 (console part)**: this checklist is the first-sign-in guide that continues from the terminal. Items 3 and 4 replace the steps' destinations with the Add-a-host wizard and the guided enrollment.
- **Verified**:
  - Console tests cover the step rules: each step's own evidence, a collector without a scope, every finished outcome, and viewers. They also cover the landing route, the progress bar's value, the single next-step button, the viewer wording, the finished state, the register link and in-place opener (used twice), and each empty state's target.
  - Mutation checks: all 27 changes to the new code were caught. Three survived at first and new tests now catch them: a stale-only scan, a viewer's findings button, and the plain `#/fleet` route opening the form.
  - The built page was loaded in Chromium under the console's real Content-Security-Policy, in light, dark and a 390 px phone width, with no console errors or policy violations.
  - Checking the screenshots found that the register link did nothing when the page was already on that URL. The empty state on Fleet now opens the form directly.
- **Not yet**: the checklist reads the first page of assets, collectors and findings, which is enough to tell whether each step is done. It refreshes when Home is opened; live refresh arrives with item 6.

## UX review, item 3: Add a host

- **Wizard**: Fleet's "Add a host" button, and the `#/fleet/add` link from Home, open a five-step wizard:
  1. **Name.** The host's name, plus a group that defaults to `default`.
  2. **What to look for.** One checkbox per host detector, each with a plain description.
     - Certificates, public keys and crypto settings are ticked by default.
     - Installed packages and programs using crypto libraries are not, because they need folders outside `/etc`.
     - A schedule: every 6 or 12 hours, every day, or every week. A host not scanned that often shows as stale.
  3. **Where to look.** Folder rows, each a name and a path, with `etc` → `/etc` to start.
     - A ticked detector that needs another folder offers it in one click: `/var/lib/dpkg` for packages, `/usr/bin` for programs.
     - The page shows the exact `policy.json` the install script writes, with a Copy button.
     - Paths follow the install script's rules: absolute, plain, and not `/`. Duplicate names and overlapping folders are refused here; the collector would refuse them later anyway.
  4. **Review**, then "Add the host".
  5. **Install.** The `--selector` options for the install script, and an enrollment for this host.
- **Safe to retry**: the host and scope IDs are chosen once, when the wizard opens.
  - A failed attempt is sent again to the same URLs.
  - Once the host is registered, its name and group are locked, and a retry sends only the scope.
- **Scope form (Manage)**:
  - Detectors are checkboxes. A detector this console does not describe stays listed and ticked, so a revision never drops it silently.
  - The revision is no longer typed: it is the active revision plus one. If another operator saved first, the server refuses, the list reloads, and the next save uses the new revision.
  - Repositories keep a text field for their detectors.
- **Assignments**: collectors are chosen from a list of enrolled, active collectors not yet assigned to the asset. Until collectors report host names (item 10), the list shows the start of each ID, the version and when it was last heard from. Nobody pastes a UUID any more.
- **Raw registration**: the old form remains below the list as "Register a repository or another asset".
- **Layout fix**: inputs had a fixed `min-width: 24rem`, which pushed every form wider than a phone screen. That includes the existing registration form. Inputs are now never wider than their container, and fieldsets and grid items can shrink.
- **Verified**:
  - Console tests (30), covering:
    - every wizard step: required name, focus on each step heading, default ticks, at least one detector, the suggested folder, the live policy, overlap and duplicate-name refusals, and Copy;
    - a failed create, then a retry to the same scope URL only, with the name locked;
    - the install options and the enrollment;
    - the scope form's automatic revision, kept unknown detectors and stale-revision reload;
    - the collector list's filtering;
    - the folder rules and the policy's exact form, as the install script writes it.
  - Mutation checks: 29 changes were applied, and 27 are now caught. Six survived at first. Three needed new tests: duplicate names, a longer folder name listed first, and the Copy label resetting. One was a test that looked before the list had loaded; it now waits. The last two were checks no input can reach (no folders at all, and `/` itself, which the path pattern already refuses), so they were removed rather than tested.
  - Writing the tests found a labelling bug: the schedule's hint was inside its `<label>`, so screen readers read it as part of the name. It is now linked with `aria-describedby`.
  - Chromium, under the console's real Content-Security-Policy:
    - the whole wizard was driven at desktop width (light) and at 390 px (dark), with no console errors or policy violations;
    - the phone run found the overflow above; after the fix, no element extends past the screen at any step.

## UX review, item 4: Enrollment that leads somewhere

- **One command to paste**: the wizard's last step, and Manage on Fleet, show a command that installs and enrolls a collector. It is filled in from the server:
  - the server's address as hosts reach it;
  - its CA certificate, written to `quantumradar-ca.pem` by a here-document;
  - the collector release;
  - in the wizard, the host's folders as `--selector` options.
  The command downloads `collector-install.sh` and `SHA256SUMS` from that release, checks the script, and runs it with `--ask-authorization`. A Copy button copies it. Server address and release are editable, and the command appears only while both are in the forms `install.sh` accepts.
- **The authorization never enters the command**: `install.sh --ask-authorization` reads it from the terminal with echo off, checks its form, and only asks when the host still has to enroll. It is never on a command line, on screen or in shell history. Without a terminal the installer stops with a message. Interrupted at the prompt, it restores the terminal's echo and removes its temporary files.
- **Token handling in the console** (item 14):
  - the authorization is kept only in component state;
  - "Copy authorization" puts it on the clipboard and clears it from the page at once; otherwise it is cleared after 60 seconds;
  - it never goes into the URL, storage, a toast, a log or any request;
  - the page says which of the two happened, and how to recover if it was not kept.
- **Countdown and live wait**:
  - "Expires in m:ss" counts down from the enrollment's 10 minutes;
  - "Waiting for the collector to enroll…" asks the server every 5 seconds, only while the tab is visible, as a background read that does not keep the session alive.
  - When the collector enrolls, the note turns green with the collector's ID and a link to Collectors, and Fleet reloads.
  - Expired or revoked enrollments offer "Issue a new enrollment".
  - A reply that arrives after a revoke, or about an older enrollment, is dropped.
- **Assigned automatically**: the server already assigns a collector to the asset in the same transaction that enrolls it. The console now says so.
- **Server**:
  - `GET /v1/assets/{assetId}/enrollments/{enrollmentId}` (operator) returns `waiting`, `enrolled` (with the collector ID), `expired` or `revoked`, and the expiry. It never returns the authorization.
  - `GET /v1/install` (operator) returns the install settings. Empty fields are settings the server was not given.
  - New `serve` flags, which need browser login:
    - `-collector-host`, which defaults to the host in `-public-origin`;
    - `-collector-ca FILE`, which accepts only PEM certificates, at most 64 KiB, each one parsed and re-encoded so nothing else in the file (a key by mistake, comments, headers) can reach a browser;
    - `-collector-release vX.Y.Z`.
  - The quickstart passes `-collector-ca=/config/public/ca.pem`.
- **Defence in depth in the console**: every value placed in the command is re-checked against `install.sh`'s own patterns. The CA must be whole base64 groups of at most 64 characters per line, and the here-document's end marker contains `_`, which base64 never does, so no certificate line can end it early. Mutation testing found that the first CA pattern let a line reading `EOF` through, which would have ended the old `EOF` marker. The server's re-encoding already made that impossible, and both checks now stand on their own.
- **Verified**:
  - Go:
    - store states, including the instant of expiry and the wrong-asset case;
    - the HTTP routes: roles, the audited denial, query refusal, 404, the shape without the authorization, and the states before and after enrollment and revocation;
    - install settings, both the defaults and 12 refused inputs, including a relabelled certificate and a named pipe.
  - Console tests (42), covering:
    - the exact command, and refusal of every injected or malformed server, release, CA and folder;
    - the countdown;
    - background polling, which stops once enrolled, expired or revoked;
    - the authorization cleared after copy and after exactly 60 seconds;
    - nothing in the URL or storage;
    - a late reply after a revoke;
    - fields the server does not have.
  - Mutation checks:
    - Go: 22 changes applied. Five survived at first. Three now have tests: the block type, the `-collector-*` usage message, and a named pipe instead of a file. One check was redundant and was removed: PEM headers, which re-encoding drops anyway. The last is equivalent in tests: formatting the expiry in UTC when the test database already runs in UTC.
    - Console: 23 changes applied. Three survived at first: the CA pattern (fixed, see above); a guard no click can reach (removed); and clearing the authorization from memory when the wait ends, which is not visible on the page and is kept on purpose.
  - `install.sh --ask-authorization` was run for real under a pseudo-terminal with a stand-in collector:
    - the stand-in received the authorization exactly;
    - the authorization never appeared on the terminal;
    - a malformed one was refused;
    - with no terminal it stops with a message (the first attempt exited silently, a POSIX `sh` rule about redirections on special built-ins, now fixed);
    - stopped at the prompt, it restored echo and left no temporary files;
    - shellcheck is clean.
  - Chromium, under the console's real Content-Security-Policy, desktop (light) and 390 px (dark):
    - the full wizard, then Copy command, Issue, Copy authorization, and a mocked server flipping to enrolled;
    - the clipboard held the authorization, and the page, URL and command did not;
    - the copied command parses in `sh` and `bash`, and its here-document wrote the CA byte for byte;
    - no console errors or policy violations, and nothing wider than the screen.
- **Not yet**:
  - the end-to-end job still installs with `--authorization-file`; a terminal-driven run there would need a pseudo-terminal on the runner;
  - there are no releases yet, so in a quickstart the console asks for the release.

## Stage 1 fast checks (plan step 5, first part)

- **What runs**: stage 1 now has four jobs.
  - **Go**: golangci-lint v2.16.0 runs next to staticcheck. It enables 18 linters: bodyclose, errcheck, errorlint, gocritic, gosec, govet, ineffassign, misspell, nilerr, noctx, nolintlint, rowserrcheck, sqlclosecheck, unconvert, unparam, unused, usestdlibvars and wastedassign.
  - **Console**: oxlint 1.97.0 and Prettier 3.10.2.
  - **Secrets in history**: gitleaks v8.30.1 over the full history, with redacted output.
  - **Workflows, scripts and Dockerfile**: zizmor 1.33.1 and hadolint v2.14.0, added to actionlint and shellcheck.
  - `make lint` runs all of them, and `.pre-commit-config.yaml` offers the fast ones as local hooks.
- **Decision: oxlint instead of ESLint.**
  - TypeScript 7 ships no compiler JavaScript API, so typescript-eslint cannot run against it.
  - ESLint's dependency tree also brings licenses outside the allowlist into the console lockfile, which OSV-Scanner checks.
  - oxlint implements ESLint's core, React, jsx-a11y, import and Vitest rules natively. Its package and its platform bindings are MIT and have no dependencies.
- **Decision: tool pinning.**
  - golangci-lint and gitleaks each get a Go module of their own (`tools/lint`, `tools/gitleaks`). Their dependency trees conflict with each other, and they must not move the versions in `tools/go.mod`.
  - zizmor is installed from PyPI by version and wheel hash, not as a container: its image's registry blob host is not reachable from the build sandbox, and the wheel has no dependencies.
  - hadolint runs from its image pinned by digest, with no network.
  - OSV-Scanner's daily tools scan now covers both new Go modules.
- **Findings fixed**:
  - **Go, by golangci-lint**:
    - errors compared with `==` now use `errors.Is` (parser results, Maven EOF), and the OIDC "unavailable" error wraps its cause with `%w`;
    - three commands called `os.Exit` with a deferred signal stop pending, and now stop first;
    - the migration's advisory unlock was unchecked. If the unlock fails, the connection, which may still hold the session lock, is now closed rather than returned to the pool;
    - the audit cursor's time was converted from an unsigned to a signed integer unchecked. A cursor with the top bit set is now refused as `invalid_cursor` (new test; a mutation removing the check is caught);
    - the loadgen report is written `0600`;
    - an always-zero parameter, a wasted assignment, and test style fixes.
  - **Workflows, by zizmor's pedantic pass**:
    - the CI PostgreSQL service now uses the digest-pinned image Compose uses, where it used a floating `postgres:16` tag;
    - matrix values reach `run:` steps through `env:`, not template expansion.
- **Exceptions, each with its reason in the config or at the line**:
  - errcheck ignores console output writes, and closes and removals on paths that have already failed. Durable writes, meaning agent state and the spool, check `Close`.
  - gosec skips:
    - file paths taken from operator flags (G304 and G703);
    - G104, which duplicates errcheck.
  - Nine gosec findings are suppressed at the line after review:
    - subprocesses with fixed binaries and no shell;
    - bounded integer conversions;
    - the seccomp pointer;
    - the session cookies, which are always `Secure`; only the CSRF cookie is readable by script, for the double-submit check;
    - seeded randomness in loadgen.
  - Five nilerr findings are deliberate: a damaged spool entry or an unreadable file is counted and skipped, and the scan goes on.
  - In the console, the React Compiler rules are off (the console does not use the compiler), and so is `prefer-tag-over-role`, because a `role="status"` live region is intended. Folder rows keep index keys, because they hold no state of their own.
  - zizmor's `self-repository` suggestion (a newer `$/` form for local actions) is off until actionlint accepts that form.
  - hadolint's DL3008 (pin apt package versions) is off, because the images apply Debian security updates at build time on purpose.
- **Formatting**: Prettier, with a 150-character print width close to the existing style, reformatted 11 console files. There are no behaviour changes; the 42 console tests pass.
- **Verified**:
  - `make lint` passes, and so does every pre-commit hook on all files.
  - The Go race suite and the coverage gate pass.
  - Seeded breakages are caught:
    - zizmor: an unpinned `actions/checkout@v4`;
    - hadolint: a missing `--no-install-recommends`;
    - gitleaks: a GitHub token in a staged file, reported redacted;
    - oxlint: a hook called conditionally, and a label with no text.
  - OSV-Scanner could not reach its advisory and license services from the build sandbox. The new npm packages are all MIT in the lockfile; CI's stage 3 checks them.
- **Rest of step 5**: Conventional Commit PR titles, a PR template and CODEOWNERS, in the follow-up below.

## Stage 1 fast checks (plan step 5, second part)

- **Pull request title**: a stage 1 job checks the title against Conventional Commits with `scripts/ci/pr-title.sh`.
  - It reads the title from the API when it runs, not from the event, so re-running the job after a rename checks the new title. Event payloads keep the old one.
  - It runs on pull requests only and is skipped on `main`; a skipped job does not fail the aggregate check.
  - The `CI` workflow grants stage 1 `pull-requests: read` for it.
  - **Decision**: titles are not checked again on each edit. That would need the `edited` event, which would rerun the whole CI whenever the description changes. A rename is fixed by re-running the job.
- **PR template**: what, why, how it was verified, and a checklist for STATUS, secrets, dependencies and docs.
- **CODEOWNERS**: the maintainer owns everything. CI, supply-chain and security-sensitive paths are listed on their own.
- **Verified**: the script accepted and refused 11 titles as expected, including a scope with a hyphen, `!`, exactly 100 and 101 characters, a newline, a capitalised scope, a missing space and trailing space. shellcheck, actionlint and zizmor pass.

## Delivery: remaining items in one pull request

- **Decision (owner, 2026-12-12)**: the remaining UX items and pipeline steps ship together in one pull request, not one per item. Each component is still its own commit, with its own entry below, so the branch can be reviewed commit by commit.

## UX review, item 5: Findings that answer questions

- **API**:
  - `GET /v1/findings` takes `sort` (`asset`, the default, by host name; `recent`; `oldest`), `state` (`current` is new, changed or present), `assetId`, `algorithm` (any case), `concern` and `q`.
    - `q` is plain text, matched with `strpos`, not `LIKE`, so `%` and `_` are ordinary characters. It is at most 100 bytes, valid UTF-8, with no control characters.
    - Unknown values are refused with `invalid_sort` or `invalid_filter`.
  - Each finding now carries `assetName`, the host's display handle, and `concerns`.
  - `GET /v1/findings/summary` counts current findings: total, new, changed, stale (counted apart), weak keys and legacy algorithms, and the eight largest algorithm and host buckets. Viewer role.
- **Concerns** are judged from the latest evidence, in one SQL definition each:
  - `weak_key`: RSA, DSA or Diffie-Hellman under 2048 bits, or elliptic curve under 224 bits;
  - `legacy_algorithm`: MD5, SHA-1, DES, triple DES, RC2 or RC4.
  - A finding whose evidence retention removed raises none.
  - **Decision**: these are fixed thresholds for now. Quantum risk arrives in milestone 4 as a separate field and column, and the table leaves room for it.
- **Cursors** now start with the sort order, then the row's identity and its sort key (host name or time). A cursor from one order is refused by another, and a time with the top bit set is refused.
- **Console**:
  - **Summary**: summary cards that filter when clicked, and algorithm and host buttons.
  - **Filters**: search runs once typing pauses for 300 ms. There are selects for state, concern, host, algorithm and sort, and a "Clear filters" button.
  - **Address**: the filters live in the address (`#/findings?concern=weak_key`) without adding history entries, so a reload or a shared link shows the same list. A link that arrives from elsewhere replaces the filters.
  - **Plain labels**: host names, kinds ("Installed package"), states ("Not seen recently") and concern badges with their definition. Unknown codes from a newer server are shown as they are.
  - **Details drawer**: all evidence and the identifiers, with the fingerprint copyable.
- **Drawer component** (towards item 7): modal, focus on its heading, Tab kept inside, Escape and backdrop close, focus returned to the opener.
- **Stacked tables** (towards item 12): `table.stack` becomes one card per row below 768 px, with the column names from `data-label`. The findings table uses it.
- **Bug found by mutation testing**: a search with a trailing space never equalled the trimmed search that was applied, so every 300 ms the list jumped back to page 1. The comparison now uses the trimmed text. A test pages a search and waits.
- **Verified**:
  - **Store tests**, against PostgreSQL, with two hosts and distinct times:
    - each filter and combinations of them;
    - concerns on each finding, and none without evidence;
    - each sort order paged two at a time against an independently sorted list;
    - cursors refused across sort orders;
    - eight invalid queries;
    - the summary, and an empty one.
  - **Store mutations**: 13 applied, all caught.
  - **HTTP tests**: parameters passed through, duplicates refused, the summary route's roles and errors.
  - **Console tests**: 47 pass.
    - 13 console mutations: two survived at first. One revealed the bug above, and the other needed a test that typed text stays as typed. All 16 are now caught.
  - **Real-browser check** (Chromium, under the console's CSP):
    - light, dark and 390 px phone layouts, with no horizontal overflow and no console errors;
    - the card click sets the address;
    - the drawer takes focus, and Escape returns it to the Details button.
  - Coverage is 85.7%.

## UX review, item 6: Live views

- **API**:
  - New `GET /v1/scans` lists scans newest received first, 25 to a page in the console. It takes `assetId` and `state` (`open`, `sealed`, `expired`). Viewer role. Unknown values are refused with `invalid_filter`. Cursors carry the receipt time and scan ID; a time with the top bit set is refused.
  - Each scan, here and in `GET /v1/scans/{scanId}`, now carries the host name, collector, mode, source, start and finish times (the collector's clock), receipt time (the server's), batches and observations accepted so far, and `visited` and `eligible` summed from the sealed coverage.
  - Migration 0006 adds the two indexes the list reads in order: all scans, and one asset's scans.
- **Decision: what "progress" means.** The server learns how many items a scan has to read only when the scan is sealed, and it then requires every item to have an outcome. So:
  - while a scan runs, the console shows a moving bar and the batches and items received so far, not a percentage it cannot know;
  - once sealed, the bar is items read of items to read (`Read 510 of 800`), and the rest are skipped, inaccessible, unsupported or over budget, shown per detector on the scan's page;
  - when any detector did not know its total, the console says so instead of drawing a bar.
- **Decision: online means a heartbeat within the last hour.** A collector reports once a run, every 15 minutes by default, so an hour allows for slow or missed runs. A collector installed with a longer `--interval` shows as offline between runs; a server-side expected interval would fix that and is left for later.
- **Console**:
  - **Scans** replaces "Scan status": no more pasting a scan ID. The list shows host, start time, state chips (Running, Complete, Partial, Failed, Timed out, plus Updating findings or Findings not updated) and progress. Host names narrow the list to that host; Fleet has a Scans link for each host. Filters live in the address (`#/scan?assetId=…&state=open`).
  - **A scan's page** shows the same facts, what it read, and a per-detector table in plain words. A link that does not name a scan is refused without a request.
  - **Refresh**: the scans list and Collectors refresh every 15 seconds; a scan's page refreshes only while it runs or its findings are being updated. Refreshes are background reads (they never keep a session alive), stop in a hidden tab, keep what the page shows until the answer arrives, and keep it if a refresh fails, except when the session has ended, which the page says. A late refresh never replaces a newer read.
  - **Collectors** show Online, Offline or Never connected, and when they were last heard from.
  - **Relative times** ("4 minutes ago", exact time on hover) on scans, collectors, the findings list and coverage. They keep counting while the page is open.
- **Verified**:
  - **Store tests**, against PostgreSQL: order, paging one at a time, progress for open, sealed and unknown-total scans, an expired scan with no projection, each filter and a combination, seven invalid queries, an empty list. 15 store mutations, all caught after adding the expired case and the finish time.
  - **HTTP tests**: filters reach the store, refused queries never call it, errors map as elsewhere.
  - **Console tests**: chips and progress text, link filters, relative times and the online boundary, the list refreshing in the background (and keeping its content on failure, and reporting an ended session), narrowing from the address, a scan page that stops refreshing once nothing can change, a link that is not a scan, collectors going offline as time passes, and a late refresh losing to a newer read. 24 console mutations: all caught, except two equivalent ones (a sealed scan always has a projection; an unreadable time already compares as offline, so that check was removed).
  - **Flaky test fixed before commit**: one test waited a fixed two ticks for the browser's address change; it now waits for the request itself, and passed 12 runs in a row.
  - **Real browser** (Chromium, light, dark and phone, under the production CSP): no overflow, no console or CSP errors, host links narrow the list, and a page left open made its first background read at 15 seconds.
  - Go: golangci-lint, staticcheck and vet clean; `go test -race -shuffle=on ./...` passes; coverage 85.8%. Console: oxlint, Prettier, typecheck, build and the CSP check pass.

## UX review, items 7 and 8: Drawers, loading and feedback

- **Drawers**: "Manage" on a host and "Change status" on a collector now open in the same modal drawer as a finding's details, instead of a panel added at the bottom of the page. The drawer:
  - takes focus on its heading and keeps Tab inside;
  - closes on Escape, the Close button or a click outside;
  - returns focus to the button that opened it;
  - stops the page behind it from scrolling.
- **Saves reload the list quietly**: after a save in a drawer, the list behind it is read again without the loading state. The table stays in place, so focus can return to the button that opened the drawer, and the drawer keeps showing the latest revision.
  - If that quiet reload fails, the list keeps what it had; a later save that needed the new revision is refused by the server as a conflict and explained.
- **Toasts**: a successful save is confirmed in a toast at the bottom right for 5 seconds, at most three at a time, in one polite live region. The same words stay next to the form, so nothing is lost when the toast goes. **Decision**: errors are never toasts; they stay next to the form, as alerts, until the next try.
- **Loading**: three placeholder lines replace "Loading…" on every page. They fade in only after a quarter of a second, so a quick answer does not flash them. Screen readers still hear "Loading…".
- **Spinners**: "Saving…" now has a spinner beside it.
- **Transitions**: drawers slide in over a fading backdrop and toasts rise in. With the system's reduced-motion setting, none of them moves.
- **Verified**:
  - **Console tests** (59 pass):
    - toasts expiring and capped at three;
    - nothing shown outside a provider;
    - placeholders still saying "Loading…" to screen readers;
    - the collector status drawer taking and returning focus and locking page scroll;
    - the Manage drawer returning focus to its own button after saves;
    - the collector list read again after a status change.
  - **Mutations**: 13 applied. Two survived until the last two tests above were added. One survivor remains: the spinner, which is decoration hidden from screen readers.
  - **Real browser** (Chromium, light, dark with reduced motion, and phone, under the production CSP):
    - focus moves into the drawer and back after Escape;
    - the page does not scroll behind it;
    - no overflow inside the drawer on a phone;
    - no console or CSP errors.
  - **Two bugs found in screenshots and fixed**:
    - the placeholders never became visible, because the shared fade-in animation had no end state;
    - in dark mode the drawer had no visible edge against the dimmed page.

## UX review, items 9 and 10: Plain language, names and copy buttons

- **Display names may contain spaces**: a host can now be called "Web server 1". **Decision**: a display name (`displayHandle`) is at most 96 bytes of valid UTF-8 and may contain:
  - letters, marks, numbers, punctuation and symbols;
  - single ASCII spaces between words, but no leading, trailing or doubled spaces.
  - Tabs, line breaks, other kinds of space (no-break, ideographic), zero-width characters and text-direction overrides are refused, so a name cannot look like another one or hide text.
  - The rule lives in one place, `contracts.ValidDisplayName`. The asset request decoder, the store and the findings cursor all use it, and OpenAPI states the same pattern for requests and responses. The other identifiers (namespace, external identity) keep the stricter token rule.
  - The console checks the same rule before sending and trims spaces at both ends and collapses repeated ones.
- **Add a host** has an optional "Display name" field. Without one, the host is shown by its identifier, as before. The review step reads, for example, "Web server 9 (web-9, in group default)".
- **Errors are sentences**: each error code the API can return now has a plain-English sentence, followed by the code and the request ID in brackets for support. Codes without a sentence fall back to "The server refused this request." (or, for 404, "That could not be found. It may have been removed."). A 403 says to ask an administrator; a failed CSRF check says to reload the page.
- **Collectors name their hosts**: `GET /v1/collectors` now returns, for each collector, the hosts it is assigned to now: `assets` (ID, display name and end of the assignment) and `assetsTruncated`.
  - The list is bounded like a host's scopes and collectors, ordered by name then ID so the bound always picks the same hosts.
  - Assignments that have ended or been revoked are left out.
  - The console shows them in an "Assigned to" column, each linking to that host's scans, with "assignment ends in …" for assignments that end and "and more not shown" when the list was cut. A collector with no assignment shows "no host".
- **Plain labels**:
  - Fleet's registration form now says "Namespace", "Identifier" and "Display name".
  - Collector statuses and detectors are shown as words ("Active", "Certificates"). An unknown detector is shown as reported, and the raw value stays in the tooltip.
  - Each collector row links to its latest scan.
- **Copy buttons** sit next to collector, host and scan IDs. Each has an accessible name ("Copy the ID …") and says "Copied" once done.
- **On phones**, the collectors table becomes one card per collector, with a label on each line, like the scan coverage table.
- **Verified**:
  - **Go**:
    - display-name rules, accepted and refused, at the decoder and the store;
    - a findings cursor carrying a spaced name;
    - collectors naming their hosts, including bound, order, ended and revoked assignments, and a collector with none.
    - Mutations: 6 in the collector-hosts query, 7 in the name rule, plus the cursor and store checks. All were caught, after an unassigned-collector test was added.
    - staticcheck first caught invisible characters written raw into a test file; they are now escape sequences.
  - **Console tests** (62 pass):
    - error sentences;
    - the display-name check;
    - the wizard sending the display name;
    - the collectors column, the wording and the copy button.
    - Mutations: 16 applied, all caught after two assertions were added (the wizard's request body and the "Copied" name).
  - **Real browser** (Chromium, light, dark and phone, under the production CSP): no horizontal overflow and no console or CSP errors. One wording fix came from the screenshots ("until in 20 days" now reads "assignment ends in 20 days").
  - **Other checks**: golangci-lint, staticcheck, race tests and gitleaks are clean; coverage is 85.8% against the 83.0% floor.
  - **Noted for item 12**: on a phone, the header's links stack in a tall column. Item 12 covers this.

## UX review, items 11 and 12: Safety, recovery and phones

- **Actions that cannot be undone ask first.** "End assignment" and "Revoke it" (an enrollment) now turn into a question in place, with the action and Cancel. This closes the "confirmation dialogs" item left over from the security baseline (item 14); revoking a collector already needed a ticked box.
  - The question says what will happen, for example "Stop collector cccccccc from scanning Web server 1? A scan it is sending now is refused."
  - Focus moves to Cancel, so a second tap or Enter does nothing harmful. Escape or Cancel puts focus back on the original button. Escape answers only the question: it does not close the drawer around it.
  - The question names its group, so a screen reader reads it when focus lands on Cancel.
  - **Decision**: an inline question rather than the browser's `confirm()` dialog. It looks the same on every device, can be tested, and stays inside the page's own focus handling.
- **A failed findings update can be retried from the console.** The audited `RetryProjection` that `server admin retry-projection` already used is now also `POST /v1/scans/{scanId}/projection/retry`:
  - operators only;
  - no request body;
  - audited as `projection.retry`;
  - answers `202` once the scan is queued again;
  - answers `404 projection_not_failed` when the scan is unknown or its update has not failed, including after an earlier retry.
  - Browser sessions need the usual CSRF proof, as for every write. OpenAPI documents the endpoint.
- **Scans say what happens next.** A scan that did not go to plan has a "What happens next" section:
  - **Timed out**: the collector stopped sending, and its next scheduled run starts a new scan.
  - **Failed**: the collector tries again on its next run; if it keeps failing, look at the collector's log on the host.
  - **Partial**: what it found is kept, but it never marks a finding as removed.
  - **Findings not updated**: operators get "Update the findings again"; other roles are told to ask an operator.
  - After a retry, or a refusal, the page reads the scan again at once. It then shows "Updating findings" and keeps watching.
  - **Decision**: the console cannot start a scan. Collectors start scans on their own schedule, and adding "scan now" would change the collector protocol. The page says so in plain words instead of offering a button that cannot work.
  - Coverage's alert about such scans now points to Scans instead of "an operator retry".
- **Signing in again returns to the same page.** The server always sends the browser back to `/` after sign-in, and the place in the console lives in the URL fragment, which the server never sees.
  - The Sign in link, and a new "Sign in again" link wherever "Your session has ended." appears (page loads, saves, and the enrollment page's background check), saves the fragment in this tab's session storage.
  - After sign-in, the console starts on that page before anything renders, so Home never loads in between.
  - **Security**: a place is kept or followed only if it is a plain console route: `#/`, a lowercase section, an optional ID, and URL-encoded filters, at most 512 characters. Anything else, including a tampered store, is ignored. The place is read once and then removed. A link opened to a particular page wins over the remembered place. If storage is unavailable, sign-in still works and lands on Home.
- **Phones**:
  - Fleet and Coverage now also become one card per row below 768 px, as the findings, scans, scan coverage and collectors tables already did. A row's actions sit side by side, a row's own heading leads its card, and captions span the card.
  - The header's sections take a row of their own and wrap, instead of a tall narrow column.
  - Fleet shows kinds and statuses in words ("Host", "Expected", "Retired").
- **Drawers**: if the control holding focus disappears (an assignment that was just ended), Tab brings focus back into the drawer instead of reaching the page behind it.
- **Verified**:
  - **Go**: an HTTP test runs the retry against PostgreSQL:
    - viewers and analysts refused and audited as denied;
    - a body refused;
    - a finished job and a bad ID answered `404`;
    - the retry queued with fresh attempts;
    - a second retry refused;
    - the audit trail in order.
    - Mutations: 6, all caught.
  - **Console tests** (71 pass):
    - the confirm flow: nothing sent before confirming, focus, Escape and other keys, the drawer staying open;
    - the next-steps section for each kind of scan and role;
    - the retry, its refusal and the reads after each;
    - sign-in links on a page, a save and the enrollment check;
    - which places are accepted, at the 512-character limit, a tampered store and storage that throws;
    - the round trip, including that Home's data is never requested;
    - focus coming back into a drawer;
    - the plain words.
    - A check now asserts that every stacked table (all six) labels each cell with its own column's heading.
  - **Mutations**: 47 applied across the new code. 6 survived at first:
    - 3 were closed with tests: keys other than Escape, the 512-character limit, and the labels;
    - 3 were equivalent and the code was simplified: a redundant state check on scans, a redundant "returned" flag, and a check for a bare `#`.
  - **Real browser** (Chromium, light, dark with reduced motion, and phone, under the production CSP):
    - the inline confirm with focus on Cancel;
    - Escape keeping the drawer open;
    - the retry toast;
    - the expired-session link remembering `#/collectors`, and the return to it;
    - no horizontal overflow on any page.
    - Two phone bugs found in screenshots and fixed: the Fleet card's actions split across columns, and the scan table's caption squeezed into a narrow column.
  - **Other checks**: gofmt, vet, staticcheck, golangci-lint, the race tests, actionlint and gitleaks are clean. Coverage is 85.8% against the 83.0% floor.
- **Noted for the pipeline (P4)**: no CI step lints `docs/api/openapi.yaml`. It is checked by hand today (it parses, and each new path lists its responses).

## Pipeline step P4: fuzzing, API drift, Semgrep, SBOM and CodeQL

- **Fuzzing** (Stage 2, new job "Fuzz"; `make fuzz`; `scripts/ci/fuzz.sh`):
  - The script finds every `Fuzz` target in the module and runs each for 20 seconds. It fails if it finds none, so a rename cannot switch fuzzing off without anyone noticing.
  - Four new targets, six in total:
    - `FuzzParse`: canonical JSON is idempotent, and parsing never panics;
    - `FuzzDecoders`: every wire decoder either refuses the input or returns a value inside the schema's bounds;
    - `FuzzValidDisplayName`: accepted names have no control or format characters and no edge or double spaces;
    - `FuzzDecodeCursor`: page cursors round-trip.
  - **Bug found and fixed**: Go's base64 decoder silently skips `\r` and `\n`, so a cursor with a line break inside it was accepted as a different spelling of the same cursor. One helper, `cursorBytes`, now refuses them at all five places cursors are read: collectors, assets, findings, scans and audit. Each place has a regression test, and a mutation of each was caught. The fuzzer's input is kept in `testdata/fuzz` so it runs on every test.
  - **Question for Ravi**: the fuzzer showed that a scope may have revision 0, zero hours of freshness, or an empty detector list. The schema allows all three, so the test follows the schema. Should a scope with no detectors, or with 0-hour freshness, be refused? This needs a decision, not a code fix.
- **API drift check**: `TestOpenAPIMatchesServedRoutes` compares the routes the server registers with the paths, methods and minimum roles in `docs/api/openapi.yaml`, in both directions.
  - Nine documented operations are not served yet: observations (2), the knowledge list and import, release activation, policy updates, exports (2) and the job list. They are listed by name in the test, so a new one fails until someone decides about it.
  - Mutations: 5, all caught.
  - This closes the gap noted under UX items 11 and 12.
- **Semgrep** (Stage 3; also in `make security`):
  - Pinned with hashes in `tools/semgrep/requirements.txt` (68 packages). Semgrep is LGPL; it is a CI tool and is never shipped, so the license allowlist does not apply to it.
  - Project rules:
    - Go: TLS verification turned off; `math/rand` outside the load generator and tests; SQL built with `fmt.Sprintf`; commands run through a shell.
    - Console: HTML from strings, inline styles (the CSP forbids them), and persistent browser storage outside tests.
  - Each rule has examples that `semgrep --test` checks (7 of 7 pass). The repository scan is clean, and planted violations were caught. Metrics and the version check are off.
- **SBOM** (Stage 3, uploaded as an artifact; `make sbom`): `scripts/ci/sbom.sh` writes a CycloneDX file with Trivy, using the same pinned image as the image scan. It fails if the file lists no Go or npm packages. A local run listed 13 shipped packages (10 Go, 3 npm).
- **CodeQL** (`.github/workflows/codeql.yml`, separate from CI because uploading needs `security-events: write`):
  - Covers Go, TypeScript and the workflows, with the `security-extended` queries.
  - Runs on pull requests, on pushes to main and weekly.
  - Fixtures, rule examples and the built console are excluded.
- **Coverage on pull requests**: the coverage job already writes the total and the floor to the run summary. The pull request comment came in P8, in the PR summary comment.
- **Owner settings**: CodeQL results show under Security → Code scanning, but they block nothing until a ruleset requires code scanning results. That is a repository setting for Ravi.
- **Checks run**:
  - gofmt, vet, staticcheck (also on the tools module) and golangci-lint are clean, and the race tests pass. Coverage is 85.9% against the 83.0% floor.
  - Fuzzing ran without failures: Parse for 30 s, Decoders for 60 s, display names for 30 s and cursors for 45 s, then the script across all six targets.
  - Semgrep, the SBOM, shellcheck, actionlint, zizmor and gitleaks are clean.
  - The console's 71 tests, typecheck, lint, format and CSP checks pass.

## Pipeline step P6: browser tests, accessibility and a load smoke

- **Browser tests** (`e2e/`, Stage 6; `make e2e`): Playwright drives the console in Chromium against the whole quickstart, with the real server, worker, Keycloak and demo collector. They replace `scripts/ci/quickstart_login.py`, which covered only the sign-in.
  - The first administrator's first sign-in through Keycloak, including the forced password change.
  - The demo findings arrive and open in a drawer, which takes focus and returns it on Escape.
  - The Add a host wizard adds a host and issues an enrollment with an install command; the test then revokes the enrollment through the confirm step.
  - Signing in from a deep link (`#/collectors`) returns to that page, and signing out works.
  - Every test fails on a CSP violation or an uncaught page error.
  - Each test runs on a desktop in light mode and on a phone in dark mode with reduced motion: 19 tests.
- **Accessibility**: axe checks WCAG 2.2 A and AA on every page, the findings drawer and each wizard step. It runs once animations end, so a drawer fading in is not measured half-transparent.
  - **Bug found and fixed**: on a phone, the install command and the `policy.json` preview scroll sideways but could not be reached by keyboard, so the end of the command could not be read without a mouse (WCAG 2.1.1). Both are now named regions that take focus and show the focus ring. The lint rule now allows exactly that pattern. A console test checks both, and removing either fix is caught.
- **Load smoke** (Stage 6, new job; `make load-smoke`; `scripts/ci/load-smoke.sh`): 10 collectors upload 200 observations a second for one minute through the real server and worker, against the same gate as the full M3 run. The result goes to the job summary.
  - This catches a change that breaks or badly slows the upload path. It is not the capacity test.
  - A local run here passed: 200 of 200 observations a second, acknowledgement p95 9.6 ms (gate 500 ms), projection lag p95 193 ms (gate 60 s), no failed scans, no duplicates.
- **Security of the tests**:
  - **Certificates are verified, not skipped.** Node checks each server's certificate against the quickstart's root. Chromium then accepts only those verified keys. Nothing goes into a system trust store.
  - **The changed admin password and the signed-in browser state** are written owner-only to a private folder (`RUNNER_TEMP` in CI). The session cookie is read only inside the page, so it never reaches a log.
  - **Traces, screenshots and videos are off.** Playwright's failure snapshot can include an enrollment authorization, so results stay in that private folder and are never uploaded.
- **Licenses**: `@axe-core/playwright` and `axe-core` are MPL-2.0. They are test tooling in their own lockfile and are never shipped, so the allowlist for shipped code does not apply to them, as with Semgrep. OSV-Scanner's tools scan now also covers `e2e/package-lock.json` and Semgrep's requirements. The `e2e` files are checked by Prettier in Stage 1.
- **Checks run**:
  - The quickstart was built and started from scratch here. All 19 browser tests passed twice: once on a fresh start, and once more against the same quickstart, which signs in with the kept password.
  - Probes confirmed the safety nets fail when they should: an injected inline script failed on CSP, and an unlabelled input failed on axe.
  - The load smoke passed. A failing report renders its reasons, and a reused work folder is refused.
  - The console's 71 tests, typecheck, lint, format, build and CSP check pass.
  - actionlint, zizmor, shellcheck, Semgrep and gitleaks are clean.
  - OSV could not reach its database from this sandbox, which blocks that host. It did parse both new lockfiles, and CI does the lookup.
- **Sandbox note**: in this sandbox, images were built from a scratch copy of the Dockerfile that trusts the sandbox's network proxy and skips `apt-get`, which cannot reach Debian's mirrors here. The repository's Dockerfile is unchanged, and CI builds with it.

## Pipeline step P7: checks, upgrades and removal

This is the terminal side of UX item 13, apart from `setup` and the production mode (see "Not done yet" below).

- **`collector check`** (the collector's "Test connection" step) tests an installed collector without scanning, uploading, renewing or changing anything:
  - its enrollment, and its certificate's expiry;
  - the CA bundle;
  - `policy.json` and each folder in it;
  - an authenticated request for its plans;
  - each assigned scope against the policy, whether or not it is due.
  - Each line starts with `ok`, `warn` or `FAIL` and says what to do. Folders are named by handle, never by path, like every other collector message.
  - Exit status: 0 means ready to scan (warnings allowed), 1 means problems to fix, and 3 means the server refused this collector. Each request is tried twice, and the whole check stops after 30 seconds.
- **`install.sh`**:
  - **Install** now runs the check before starting the timer. A refused collector stops the install. Any other problem leaves the collector installed, and the script exits 1 with the next step.
  - **`--check`** runs the check as the collector's account, with the server address the service uses.
  - **`--upgrade`** replaces the binary through a rename, after verifying it exactly as a new install does. It keeps the enrollment, settings and spool, then runs the check. A binary that fails its checksum leaves the old one in place.
  - **`--uninstall`** removes the service, timer, binary and settings. It keeps the enrollment and spool, so installing again needs no new enrollment.
  - **`--uninstall --purge`** also deletes the enrollment, the spool and the account. It reminds you to revoke the collector in the console as well.
  - These modes refuse any option that would change a setting, rather than ignoring it.
- **`server doctor`** takes the flags `serve` takes and changes nothing; the database is read, never migrated. Beside a server running as process 1, as in a container, it needs no flags: `docker compose exec server server doctor`. It checks:
  - the issuer, TLS and client CA files: whether they load and belong together, when they expire (a warning 30 days before, a failure once expired or not yet valid), and keys that group or others can read;
  - whether the client CA trusts the collector issuer, through any middle certificates. Without that, no collector could connect;
  - the database: whether it connects, and whether its schema version is behind this server (serve applies the rest) or newer (a failure);
  - jobs that have waited more than 5 minutes (is the worker running?), and scans whose findings could not be updated;
  - active collectors not heard from in a day;
  - Keycloak's key set, and the client secret file's permissions.
  - The quickstart's start message now names the command.
- **Supporting changes**:
  - `postgres.SchemaVersions` reads the version without creating the migration table.
  - `serve`'s 23 flags moved into one shared definition, so `doctor` accepts exactly the same flags.
- **Checks run**:
  - **Go tests**: the collector check has 7 tests (ready, each kind of problem, not enrolled, expiry, unassigned, unreachable, revoked, and that nothing changes). The doctor has 6, including an issuer behind a middle certificate and borrowing the running server's flags. Schema versions have 1.
  - **Mutations**: 18 on the check, and 28 on the doctor and its flag borrowing. All were caught after adding tests for the overdue-job threshold and for a chain with a middle certificate. A test that would have needed root was rewritten so it never skips.
  - **The installer, for real here as root, against the running quickstart**: it installed, enrolled and checked; then `--check`, `--upgrade`, an upgrade with a bad checksum (refused, old binary kept), every option guard, `--uninstall`, and `--uninstall --purge`. A revoked collector made `--check` exit 3 and a re-install stop. This sandbox has no running systemd, so `systemctl` was a stub that logged its calls. CI now runs check, upgrade and both uninstalls under real systemd.
  - **The doctor in the real quickstart container**: it reported every check `ok` and exited 0. CI now runs it after the quickstart starts.
  - **Other checks**: gofmt, vet, staticcheck, golangci-lint (it caught a slice-aliasing risk in the new tests, now fixed), the race tests, shellcheck, actionlint, zizmor, gitleaks and Semgrep are clean. Coverage is 86.1% against the 83.0% floor.
- **Not done yet, waiting on decisions**:
  - **`setup` (a guided production install) and a production mode**: these waited on decision 6, whether these commands belong in a new `quantumradar` command (since settled; see "Decision 6"). They also need the release artifacts from P5. `check` and `doctor` live in the existing binaries for now and could move without changing how they behave.
  - **A System health page in the console**: this would show the doctor's checks that need no file access. It is left for after that decision.

## Pipeline step P5: reproducible, signed releases

- **GoReleaser** (`.goreleaser.yaml`, pinned in `tools/goreleaser` at v2.20.6, MIT, in a module of its own) builds `server`, `worker` and `collector` for Linux amd64 and arm64, `SHA256SUMS` and the changelog. The file names are the ones `install.sh --version` already downloads, so existing install commands keep working.
- **Reproducible binaries**: `-trimpath`, an empty build ID, no cgo, and file times from the commit. `scripts/ci/reproducible.sh` (`make reproducible`, Stage 5 and the release) builds the commit twice, in two folders with separate Go caches, and fails on any difference.
  - Checked here: two builds matched for all 7 files. With `-trimpath` removed, the check failed, as it should.
  - A tagged build and a snapshot of the same commit give identical `server` and `worker`. The collector differs only because it embeds its version. The README says how to reproduce each.
- **The collector knows its version**: `collector version` prints it. GoReleaser sets it from the tag, and the Dockerfile from a `VERSION` build argument that the release passes; other builds say `dev`. It is the version the collector already reports at enrollment and in heartbeats, which was the fixed text `0.3.0` until now. `install.sh --upgrade` now says "Upgraded the collector from X to Y", and older collectors without the command show as "an earlier version". Control characters in a version are stripped before printing. CI checks the message.
- **What a release may contain** (`scripts/ci/release-files.sh`, in Stage 5 and the release): exactly the 6 binaries, `collector-install.sh`, `SHA256SUMS` and, in a release, its signature. Every file must be in `SHA256SUMS` and match it, and nothing else may be listed. Each binary must be a static Linux executable for its machine. Probes: a missing signature, a changed checksum and an extra listed file each fail.
- **What an image may contain** (`scripts/ci/image-contents.sh`, in Stage 5 for the scanner image, Stage 6 for the server image and the release for both). It lists every path in the image and fails on anything from `e2e/` or `tools/`, `node_modules`, Playwright, axe, Semgrep, Go sources or test files, lockfiles, `.git` or `testdata`. Both images passed. An image with `e2e/node_modules/@axe-core` added was refused.
- **The SBOM** (`scripts/ci/sbom.sh`) now skips `e2e/` and `dist/` too. It also fails if it ever lists Playwright or axe. Trivy already left them out as development packages, so this is a guard, not a fix.
- **The release workflow** (`release.yml`, rewritten). Each job holds only what it needs:
  - **binaries**: build with GoReleaser; sign `SHA256SUMS` keyless with Sigstore (cosign; the bundle is `SHA256SUMS.sigstore.json`) and verify the signature against this workflow's identity; check the files; rebuild and compare; write the SBOM. Then attest build provenance and the SBOM for every file listed in `SHA256SUMS`. It can read the repository but not write to it.
  - **images**: the server *and* the scanner image, each on native amd64 and arm64 runners. Each is checked for contents, Trivy-scanned (failing on a fixable HIGH or CRITICAL), pushed, and given provenance and SBOM attestations in the registry.
  - **manifest**: one multi-architecture tag per image. The tag and each platform are signed with cosign, the signature is verified, and the tag gets its own provenance.
  - **publish**: the only job that can write to the repository, and it builds nothing. It re-checks the checksums, then creates the release with the changelog and the verification steps (`.github/release-notes.md`). It runs in a `release` environment, so the owner can require approval.
  - There are no long-lived keys: signing uses the workflow's short-lived GitHub identity. New actions are pinned to commit SHAs (cosign-installer v4.1.4, attest-build-provenance v4.2.2, attest-sbom v4.1.0, download-artifact v8.0.2), resolved from the tags with `git ls-remote`. zizmor is clean, including its strictest profile.
- **Stage 5** now builds with GoReleaser as a release does, runs the release-files check, and builds a second time to compare. `make build` does the same, and `make ci` adds `make reproducible`. OSV-Scanner's tools scan covers GoReleaser's module.
- **Decisions**:
  - **Test-only accessibility tools (axe, MPL-2.0)**: accepted by the owner on 2026-12-12. They stay in `e2e/`, never ship, and are not under the shipped-dependency license allowlist. The image, release-file and SBOM checks above enforce "never ship".
  - **release-please is not added.** Its pull requests would need a token or GitHub App beyond the default `GITHUB_TOKEN`, so that CI runs on them. That is the owner's decision. Until then, a release is a tag, and GoReleaser writes the changelog from the Conventional Commit history.
  - **Images are not bit-for-bit reproducible**: they apply Debian's security updates at build time, deliberately, so a fix does not wait for a new base image. Their signed provenance records how each was built.
- **Checks run**:
  - `goreleaser check`; snapshot and tagged builds; the reproducibility check passing, and failing on a non-reproducible build.
  - The release-files and image-contents checks, with the probes above.
  - A Docker build with `VERSION=9.9.9`, whose collector printed `9.9.9`.
  - The installer's upgrade, with a stand-in old collector and a new one.
  - gofmt, vet, staticcheck, golangci-lint, the race tests, coverage 86.1% (floor 83.0%), shellcheck, hadolint, actionlint, zizmor, Semgrep and gitleaks.
  - **Not run here**: the release workflow itself. It needs a tag, GitHub's OIDC identity and GHCR. Its first real run is the first tag, so a test tag such as `v0.4.0-rc` (a pre-release name, which the tag filter ignores) cannot exercise it either. The first release should be watched.
- **Owner settings for releases**: Settings → Environments → `release`, with required reviewers, makes each release wait for approval before it is published.

## Pipeline step P8: visibility and dependency updates

- **PR summary comment** (`pr-summary.yml`, `scripts/ci/pr-summary.sh`): after CI finishes on a pull request, one comment lists every check with its result and time, the total coverage against the floor, and a link to the run. Later runs update the same comment, so it never piles up.
  - It runs on `workflow_run`, from the default branch's code, so it can comment on pull requests from forks too. It needs `pull-requests: write` and `actions: read` and nothing else, and never runs the pull request's code.
  - Everything from the pull request's run is treated as untrusted, because a pull request can rename its jobs. Names are reduced to plain characters, with no links, mentions, HTML or table breaks. The coverage must be a number, read from a 16-byte artifact the coverage job now uploads. The pull request is found by branch, then checked against the exact commit.
  - Checked here against a real past run of this repository, without posting: it found pull request #36 and listed its 17 checks with their times. A probe name with a link, a mention, HTML, a table break and `www.` came out as inert text.
- **OpenSSF Scorecard** (`scorecard.yml`): weekly, on `main`, and when branch protection changes. Results go to code scanning and to the Scorecard API, for the badge. The action is pinned to the commit behind v2.6.0's annotated tag.
- **Badges** in the README: CI on `main`, CodeQL, Scorecard and the license. A release badge waits for the first release.
- **Dependency updates: Dependabot** (`.github/dependabot.yml`), one grouped pull request a week per ecosystem. It covers Go modules (the root and all five tool modules), npm (`web`, `e2e`), pip (Semgrep, zizmor), GitHub Actions (the workflows and the shared setup action), the Dockerfile's images and Compose's images.
  - A new release waits 7 days before it is proposed; security updates come at once.
  - Titles pass the Conventional Commit check (`build(deps): ...`), and every update goes through the full CI, OSV-Scanner and license allowlist included.
  - The file validates against the published Dependabot schema.
- **CONTRIBUTING** now describes every workflow beside CI: CodeQL, Scorecard, the PR summary, Dependabot and the release.
- **Choices made, open to change** (open decisions 2 to 4):
  - **Coverage on pull requests**: self-hosted, in the PR summary comment. It needs no third-party service or token. Codecov could still be added for changed-line coverage, if wanted.
  - **SonarQube Cloud is not added.** It needs the owner to sign up and add a token. In the meantime, golangci-lint, staticcheck, CodeQL and Semgrep cover most of what it would check for Go and TypeScript.
  - **Dependabot rather than Renovate**: Dependabot is built into GitHub. Renovate would need its GitHub App installed with write access to the repository. Switching later means replacing one file.
- **Stages 4 and 7**: no new jobs. Stage 4, code quality, is the linters already in Stage 1, plus CodeQL and Semgrep. Stage 7, nightly, is the daily vulnerability watch, plus the weekly CodeQL and Scorecard runs. If SonarQube Cloud is added, it becomes Stage 4.
- **Checks run**:
  - actionlint;
  - zizmor, both the default profile and the strictest. Its one remaining note, on Scorecard's concurrency, is left as is: Scorecard accepts results only from a workflow with no extra settings at the top level;
  - shellcheck on the new script, and the dry run and probe above.
  - **Not run here**: Scorecard, Dependabot and the comment itself. They need GitHub. The first pull request after this merges will show the comment.
- **Owner settings**:
  - Settings → Code security → enable Dependabot security updates. The version updates in the file need no setting.
  - Branch protection or rulesets as listed before. Scorecard will report on them.

## Decision 6: the `quantumradar` admin command, setup, production mode and System health

The owner settled decision 6: `setup` and `doctor` go in a new `quantumradar` command. The owner then approved all four parts, with Docker Compose for production. They are one pull request, one commit per part.

- **`quantumradar` command** (`cmd/quantumradar`):
  - It has `doctor`, `setup` and `version`.
  - Doctor moved into `internal/doctor`, unchanged in behavior. `server doctor` still works for existing scripts.
  - The server's flags moved into `internal/serverconfig`, so `serve`, `doctor` and `setup` read them the same way.
  - Releases now publish `quantumradar` for Linux amd64 and arm64, in `SHA256SUMS` like the others, and the server image includes it.
- **`quantumradar setup -dir DIR`**: a guided production install. It asks for each input, or takes it as a flag. `-no-input` never asks.
  - It checks each answer before the next question:
    - the TLS certificate covers the public name, is current, matches its key and chains to the given CA;
    - the collector issuer loads and chains to the collector root;
    - the database URL file parses and does not point at the container itself; a database it cannot reach from here is only a warning;
    - Keycloak's discovery document names exactly that realm, with an https key set;
    - the client secret is one line;
    - each file has a size limit.
  - A wrong answer is explained and asked again, up to three times.
  - It writes a new or empty folder, 0700, with every file 0600 and created exclusively.
  - It then runs doctor on what it wrote and prints the remaining steps.
  - It never prints a secret, and secrets come only from files.
  - Its tests use a real database, a real TLS PKI and a fake Keycloak over TLS. They cover 18 refusal cases, the questions at the terminal, the warnings, the file modes, and that a second run refuses a full folder. Mutation testing caught every mutant that mattered. The two that survived are equivalent, or a defense in depth no input can reach.
- **Production mode** (`deploy/production/compose.yaml`, embedded in `quantumradar`):
  - The server and the worker run from `ghcr.io/rockstarravo/quantumradar-server:${QR_VERSION}`, as the user who ran setup, read-only, with no capabilities and no-new-privileges.
  - Each container mounts only its own folder.
  - The certificates, PostgreSQL and Keycloak are the operator's own.
  - The Compose project is `quantumradar-production`. A first run showed that the quickstart's project, named after its folder, would otherwise share the name and replace the quickstart's server.
  - The README has a new Production section: install, start, check, upgrade and verifying the image with cosign.
  - **Checked for real here**, end to end:
    - the image was built with `quantumradar`;
    - a separate PostgreSQL and Keycloak ran with their own CAs;
    - setup ran as an ordinary user (uid 1500) and `docker compose up` followed;
    - `quantumradar doctor` inside the server was healthy (schema 6, worker keeping up), and the containers run as uid 1500;
    - an administrator signed in through Keycloak in Chromium.
  - **In CI**: Stage 6 now repeats this run on every pull request, after the quickstart (`scripts/ci/production-check.sh`).
- **System health page** (administrators):
  - `GET /v1/system/health` shows, from inside the running server:
    - when the collector issuer and the TLS certificate it loaded expire;
    - the database checks doctor makes: schema, worker, failed findings updates and quiet collectors.
  - Each check says what to do, without paths or secrets.
  - A refused read is audited as `health.read`. An allowed read writes nothing.
  - The page is in OpenAPI.
  - The console page is a table that stacks on a phone, with "Check again".
  - Checked against the real server in Chromium: all five checks showed, axe found nothing in light or dark mode, and there were no CSP errors. Stage 6 now runs axe on it, and a test checks its rows.
- **Checks run**:
  - gofmt, vet, staticcheck and golangci-lint are clean, and the race tests pass. Coverage is 86.4% against the 83.0% floor.
  - The console's 74 tests, lint, format and build pass.
  - actionlint, zizmor, Semgrep, hadolint, shellcheck, gitleaks and the license check are clean.
  - `make build` lists all ten release files.
  - **Not run here**: OSV-Scanner, because this sandbox cannot reach api.osv.dev. No dependency changed. CI runs it.
- **Owner settings mentioned by the owner (not verified here, because the API refused to read branch protection)**:
  - Branch protection on `main`, with linear history on. Pull requests are therefore squash- or rebase-merged.
  - A `release` environment with the owner as reviewer.
  - Dependabot security updates.
  - Private vulnerability reporting.
- **Still open**:
  - a token for release-please;
  - bounds for DecodeScope.
- **Decision 1 settled by the owner: OSV-Scanner alone, without GitHub's Dependency Review.**
  - OSV-Scanner's database includes GitHub's advisories, plus others such as the Go vulnerability database.
  - It checks the whole lockfile, not only what a pull request changes.
  - Dependabot alerts watch GitHub's advisories on `main` as well.
  - The first version tag will be the first real release run.

## 2026-12-16 · Decision and migration checks

C1 and C5. Use a synthetic nginx configuration in the real managed collector test. Check the exact priority, rule and advice through the browser. Verify the existing assessment basis survives an upgrade from schema 7 and a repeated migration. These tests are part of the ordinary CI stages.

## M4 piece 0: the testing standard and its gates

- **Go coverage gate** (`tools/covergate`, run by `scripts/ci/coverage-gate.sh`):
  - It counts shipped code only. It leaves out the test helpers `internal/loadgen`, `cmd/loadgen`, `internal/postgres/pgtest` and `internal/identity/identitytest`.
  - It fails:
    - below the floor in `.github/coverage-floor`, now **90.0** (was 83.0);
    - when any shipped package is under 85%;
    - when an M4 package (`internal/knowledge`, `internal/assessment`) is under 95%;
    - when the pull request's changed shipped lines are under 90% covered.
  - It writes a per-package table to the job summary and passes the figures to the pull request summary comment.
  - The gate has its own tests in CI.
  - The tool is a module of its own under `tools/`, so the shipped module gains no dependency.
- **The gap to 90% was closed with real tests, not exclusions.** Two small refactors were needed, because a sandboxed child process cannot record coverage:
  - The seccomp install step takes the built filter as an argument. A test installs an allow-all program in a locked thread and checks that seccomp mode is on.
  - The collector's worker restriction is a package variable (`restrictWorker`). Tests replace it to prove an unrestricted worker serves nothing.
- **Console coverage**: `@vitest/coverage-v8` 4.1.12 (MIT, a dev dependency only), with thresholds of 90 for statements, branches, functions and lines. Its new transitive packages are MIT, BSD-3-Clause and ISC.
- **Coverage files stay in the workflow** as artifacts (`coverage-profile-go`, `coverage-total`, `coverage-console`). Nothing is uploaded anywhere else, and no token is used.
- **Mutation testing**:
  - Tool: gremlins **v0.6.0**, pinned in `tools/go.mod`. v0.7 and v0.8 need Go 1.27, which this repository does not use yet.
  - It runs in `mutation.yml` weekly and on dispatch, one job per package. It fails under 80% killed.
  - Packages: `internal/inventory`, `internal/agent` and `internal/knowledge`.
  - Results measured here:

    | Package | Killed | Lived | Not covered | Efficacy |
    | --- | --- | --- | --- | --- |
    | internal/inventory | 245 | 20 | 198 | 92.45% |
    | internal/agent | 248 | 61 | 27 | 80.26% |
    | internal/knowledge | 78 | 0 | 12 | 100% |

  - **Survivors, explained** (counted, not each proved):
    - Agent, 61 lived:
      - 14 change the status code returned beside an error, or the index in an error message. These are probably equivalent, because callers read only the error. This has not been proved.
      - 2 change connection-timeout constants, which no test can observe without waiting.
      - 30 move a limit check by one (`<` against `<=`, `+1`). **These are real gaps**: no test sits exactly on the limit.
      - 15 negate an error check on a filesystem or ownership call (rename, sync, write, file owner) that the tests cannot make fail. **These are real gaps too.**
      - All are recorded as debt: edge tests are added when the code is next changed.
    - Inventory, 20 lived, of the same kinds: 13 limit edges, 5 negated checks, 2 arithmetic.
    - Gremlins reported 198 inventory mutants as "not covered". On 118 of the 127 lines that Go's profile records, Go's own coverage shows the line run. Gremlins' attribution is wrong there; the cause has not been found. The figure is therefore not a coverage gap.
    - Knowledge: the 12 "not covered" are expressions inside `switch` cases, which Go's coverage shows run (100%).
- **golangci-lint** adds `gocognit` (over 20), `dupl` (150 tokens) and `contextcheck`.
  - 33 existing functions carry a `//nolint:gocognit` with a reason: transaction steps, query builders, parsers, scan loops, wire mappings and command steps.
  - This is recorded debt. A function is split when it is next changed for another reason.
  - New code has no suppressions.
- **E2E**: the phone project was removed. A "desktop dark" project (Desktop Chrome, dark scheme, reduced motion) takes its place, so dark mode is still checked.
- **`TestZeroFalseRemovals`** needed no change. It already uses `pgtest.RequireDatabase`: it skips without a database, and fails when `QR_REQUIRE_DATABASE=1` and none is reachable.
- **Figures measured here** (all packages, race-free coverage run against PostgreSQL):
  - Go, shipped code: **90.70%** (floor 90.00%).
  - Changed lines: **99.2%** (382 of 385).
  - Every package is at least 85%. The lowest are `internal/postgres` 85.5%, `cmd/worker` 86.0%, `internal/jobs` 87.2% and `internal/agent` 87.8%. `internal/knowledge` is 100%.
  - Console: statements 97.72%, branches 91.1%, functions 97.58%, lines 98.17%.
  - The tests pass race-enabled and shuffled, three times.
- **The pull request summary** script now shows changed-lines and console coverage and the package table. That workflow runs the default branch's copy of the script, so the new lines appear only on pull requests opened after this one merges.

## 2026-12-16 · Certificate metadata

R8 first step. The standalone report now distinguishes the subject public key from the signature on the certificate. Only crypto/x509 signature names are accepted across the subprocess boundary. Unknown issuer signatures stay absent. Managed contract v1 still carries the subject only. A managed issuer field needs a compatible protocol and storage rollout. A signature name does not establish chain validity or active TLS use.

## M4 piece 1: rules as data (`internal/knowledge`)

- **Format**:
  - A versioned JSON ruleset with `schemaVersion`, `releaseVersion`, `releasedAt`, `aliases` and `rules`.
  - Each rule names one algorithm or one library, optionally a purpose and a key-size band. It gives:
    - quantum exposure (`vulnerable`, `resistant`, `not_applicable`, `unknown`);
    - classical standing (`acceptable`, `deprecated`, `broken`, `unknown`);
    - default purposes by artifact kind, each marked as assumed when used;
    - reason codes;
    - missing facts;
    - citations.
- **Strict loading**:
  - The loader refuses: more than 1 MiB, duplicate keys, depth over 16, non-integers, unknown fields, an unsupported schema version, over 2,000 rules or 4,000 aliases, and any name or code outside a fixed character set.
  - Because of that character set, templates, expressions, regexes and shell text cannot appear in a value.
  - Citations must be on `https://csrc.nist.gov/pubs/` or `https://nvlpubs.nist.gov/nistpubs/`, with no query, fragment or `..`.
  - Aliases may not chain, cycle, repeat in any case, shadow a rule's name, or point at a name no rule uses.
  - Rules that could match the same evidence at the same precedence are refused at load.
  - Rule data is only compared, never evaluated.
- **Precedence**: a rule with a purpose beats one without. A key-size band beats no band. A tie cannot happen, because load refuses it.
- **Unknown input gives an explicit unknown**, with a reason code: `no_algorithm_or_library`, `unrecognized_algorithm`, `unrecognized_library` or `no_rule_for_these_facts`. It also names the missing fact.
- **The baseline** (`baseline.json`, release 2026.12.0, 70 rules, 66 aliases) is embedded with `go:embed`. Its digest is the SHA-256 of the RFC 8785 canonical bytes, pinned in `baseline.sha256`.
  - The server and the worker load it before anything else and refuse to start on any failure.
  - `quantumradar rules` prints the release, schema, date, digest and counts.
  - The current digest is `sha256:330029d07d9bb26fdddd9d2361db12ca48e759e11a4e59eeba1188a5e6f01cff`.
- **Ready for signed updates later**:
  - The digest is over canonical bytes, so a TUF target hash can be checked against the same value.
  - The loader takes bytes and has no file or network access.
  - `releaseVersion` and `releasedAt` give rollback checks something to compare.
- **Tests**:
  - unit tests;
  - a refusal table of 57 cases, each checked to fail for its intended reason;
  - precedence fixtures;
  - a golden table of every algorithm a detector can emit, with its reviewed rule, exposure and standing. A new detector value fails the test until it is classified;
  - every detector library is recognized and unknown;
  - properties: reformatting and key order leave the digest unchanged; rule order leaves the index unchanged; Lookup is total and deterministic over 5,000 random inputs;
  - `FuzzLoadRuleset` (picked up by `scripts/ci/fuzz.sh`);
  - a PostgreSQL parity test.
  - Results: 100% statement coverage and 100% of mutants killed.
- **Parity with today's SQL concerns**: `weak_key` and `legacy_algorithm` from the inventory's SQL match the rules' `weak_key_size` and `legacy_algorithm` reason codes exactly. The test checks 2,262 name and key-size pairs against real PostgreSQL: every name either side knows, in three cases, at sizes around each edge, and with no size.
- **Decisions that differ from or add to the plan** (for the owner to confirm):
  1. RSA, DSA and DH under 2048 bits, and EC keys under 224 bits, have quantum exposure `not_applicable` with classical standing `deprecated` (`weak_key_size`, SP 800-131A r2). Such a key is already classically weak, so its quantum exposure is not what decides its fate. This follows the plan's wording and is **flagged**: if the owner prefers `vulnerable` for these, it is a data change.
  2. DSA is `deprecated` in every band, because FIPS 186-5 withdrew DSA for signing.
  3. SHA-224 is an explicit unknown (`not_classified_in_this_release`) until its classification is reviewed.
  4. ChaCha20-Poly1305 is `resistant` and `acceptable`, but carries `not_nist_approved`. It is cited to IR 8547 for the symmetric argument only.
  5. NIST IR 8547 is cited at its initial public draft URL (`/pubs/ir/8547/ipd`), its current form.
  6. AES is `resistant` at every key size, following IR 8547's treatment of AES-128/192/256. KNOWLEDGE_BASE.md singles out AES-256, so this is noted here.
  7. The aliases `rsaEncryption`, `RSASSA-PSS`, `RSAES-OAEP`, `DiffieHellman`, `FFDH`, `TDEA` and `ARCFOUR` were **left out**. With them the rules would call more names weak or legacy than today's SQL does, and the plan requires an exact match. No detector emits them. They can come back when assessment replaces the SQL concerns.
  8. A key-size band with no upper bound takes every larger size. Before this, an RSA key over 65,536 bits came back unknown.
  9. KNOWLEDGE_BASE.md proposes a separate rules repository. Per the owner's decision, the rules ship embedded for now. The rule output fields it lists (evidence IDs, release digest, policy version) belong to the assessment result in piece 2.
- To support the golden test, the detectors' Java, Python and Maven vocabularies became lookup maps instead of `switch` statements. Behaviour did not change, and the detectors' tests pass unchanged.
- **Load generator fix, found by this pull request's CI**: the lab test failed once on arm64, at 283.3 observations/s against a 297 minimum.
  - Root cause: the test's fixed seed puts one collector's last scan 1.4 ms before its 3-second window closes. A wake-up delayed by more than that, which is ordinary under the race detector on a busy runner, made the generator drop that scan as "after the window". Losing one of 18 scans is 94.4%, a fail. The same edge exists on main, where the test passed by luck.
  - Fix: a scan due inside the window is still sent when it starts up to one interval after its slot. A scan further behind is still not sent, so a server that cannot keep up still shows as a shortfall.
  - `TestStartsInWindow` fails with the old rule and passes with the new one.

## M4 rules decisions: what to move to, and the owner's rulings

The owner ruled on the five flags from piece 1, and asked that every vulnerable result say what to move to. Each rating was then checked against NIST's own text. The sources and quotes are in [RULE_SOURCES.md](RULE_SOURCES.md); a test fails if the rules cite a page that list does not have, or the reverse.

- **The owner's rulings**:
  1. Keys that are already too small (RSA, DSA and DH under 2048 bits, EC under 224 bits) are now `vulnerable`, with classical standing `deprecated`. They keep the `weak_key_size` reason, so the inventory's SQL parity test still passes. The owner's reason: the product's purpose is to show people what is vulnerable, plainly.
  2. DSA is `deprecated` and `vulnerable` at every size (FIPS 186-5 no longer approves it for signing), and the advice is ML-DSA or SLH-DSA.
  3. AES stays `resistant` at every size, per IR 8547: 128-bit symmetric security meets category 1. AES-128 and AES-192 now carry advice, `prefer_for_long_term_secrecy`, to use AES-256 for secrets that must last. A reported size of 0 gets no advice.
  4. ChaCha20 and ChaCha20-Poly1305 stay `resistant`. Their reason is renamed from `not_nist_approved` to `not_covered_by_nist`, because NIST's documents do not mention them at all; RC2 and RC4 get the same reason.
  5. SHA-224, SHA-512/224 and SHA3-224 are `not_applicable` and `deprecated`, with reasons `security_strength_112` and `disallowed_after_2030` (SP 800-131A Rev. 3 draft and IR 8547). The advice is SHA-256 or SHA-3.
- **Every bad rating says what to do**. A rule that is `vulnerable`, `deprecated` or `broken` must carry at least one recommendation, or the ruleset is refused at load. A recommendation:
  - has a code: `replace_with` or `prefer_for_long_term_secrecy`;
  - may be for one purpose, such as signing or key transport. A result shows only the advice for its purposes, or all of it when the purpose is unknown;
  - names 1 to 4 algorithms, each of which must have a rule that is not vulnerable and is classically acceptable. A rule cannot recommend its own algorithm unless it names a key size;
  - is never on a library rule. At most 4 per rule.
  - Examples: an RSA 2048 certificate gets "replace with ML-DSA or SLH-DSA for signing, ML-KEM for key transport"; TLS 1.0 gets "replace with TLS 1.3 or TLS 1.2"; MD5 and SHA-1 get "SHA-256 or SHA-3"; DES, 3DES, RC2 and RC4 get "AES".
- **Display wording (for the console in a later piece)**: `resistant` is shown as "Resistant under current NIST standards", with "as of rules 2026.12.1". The owner asked for this because today's resistant algorithms may not stay so. The stored value stays `resistant`.
- **Citation fixes found by checking the text**:
  - IR 8547 is now cited at its final version (`/pubs/ir/8547/final`, October 2026) instead of the draft.
  - MD5 now cites SP 800-52 Rev. 2 ("MD5 is not a NIST-approved algorithm"); SP 800-131A Rev. 2 does not name it.
  - DES now cites FIPS 46-3, which NIST lists as withdrawn.
  - P-224 was checked: SP 800-131A Rev. 3 draft keeps 224-bit curves acceptable through 2030, so the 224-bit edge is unchanged.
- **The baseline** is release 2026.12.1: 73 rules, 66 aliases. Digest `sha256:e120752a412b8aea53c1d35fde9f5071fbd8cbb4824e291c9856ded3081615a9`. The schema version stays 1, because no release has shipped yet.
- **Tests**: 23 new refusal cases, each checked to fail for its intended reason; the advice follows the purpose and is copied, not shared; a reviewed table of the advice for each bad rating; and the sources test.
- **Open, for the owner**:
  1. SP 800-131A Rev. 2 says three-key 3DES encryption is "Disallowed after 2023". The scale has no "disallowed", so 3DES is `deprecated`. It could be rated `broken`, or a `disallowed` standing could be added.
  2. MD5, RC4 and RC2 are rated `broken`, but no NIST text says "broken"; NIST only says they are not approved. The IETF says it (RFC 6151, RFC 7465), but citations are limited to NIST. Allowing the IETF as a second source is a choice for the owner.
  3. IR 8547 final adds federal deadlines: key establishment moved by 31 December 2030, signatures by 31 December 2031. These belong in ranking, in the assessment piece.
- **Console fix, found by this pull request's CI**: "opens the Add a host wizard from its link" failed once: after Cancel the link had moved to `#/fleet`, but the wizard was still open.
  - Root cause: Fleet reopened the wizard from an effect whenever the link was `#/fleet/add`. Testing Library turns act off while it waits for an element, so on a slow runner the Cancel click could land before that effect ran; the effect then ran and reopened the wizard. A person clicking Cancel straight away could hit the same.
  - Fix: the wizard opens while rendering, only when the link changes to `#/fleet/add`, so nothing runs late.
  - A new test renders outside act and clicks Cancel the moment the wizard appears: it fails on the old code every time, and passes now. The existing test also checks that following the link again reopens the wizard.

## 2026-12-16 · Release and browser safeguards

C2–C6 first pass. Check tagged commit ancestry and successful main push CI and CodeQL before an environment gate for signing and image writes. Configure release reviewers and protected tags in repository settings. Use a narrow Chromium viewport for keyboard navigation. Run a separate weekly or manual synthetic ingestion and logical restore exercise. Its summary records the commit and timings. This is not a production disaster recovery test or a browser latency benchmark.

The Chromium job now tries the installed libraries before requesting extra system packages. A Microsoft package index returned 403 during the unrelated browser dependency setup in CI run 49701351397.

## M4 piece 2: the assessment engine (`internal/assessment`)

- **What it does**: `Assess(result, policy, context)` turns the rules' answer for one piece of evidence into a priority: High, Medium, Low or Unknown. It is a pure function: no I/O, clock, randomness or package state. There is no numeric score; tiers are only compared. README's "How priority is decided" explains it for users.
- **Owner decisions applied (2026-12-13)**:
  - Tiers rank High > Medium > Low > Unknown.
  - A host nobody has described faces the internet, with data that must stay secret 2 years (`DefaultConfidentialityYears`, `DefaultReach`).
  - The High line for key exchange is 5 years of secrecy.
- **Policy v1**, compiled in, first match per purpose; the finding takes its highest purpose:
  1. classical broken or deprecated → High (`weak_today`);
  2. vulnerable key exchange, key transport or encryption, 5 or more years → High (`recorded_traffic_decryptable_later`);
  3. vulnerable signature or authentication, internet host, criticality high → High;
  4. other vulnerable signature or authentication → Medium. On an internet host with criticality unknown, `criticality` is listed as missing, because setting it could make this High;
  5. vulnerable key exchange, under 5 years → Medium;
  6. vulnerable with purpose unknown → Medium, `purpose` missing;
  7. resistant, or not applicable and classically acceptable → Low;
  8. anything else → Unknown. The last row is the fallback.
- **Assumptions are exact**: a fact is listed as assumed only if a rule that decided the priority looked at it and nobody gave it.
  - Example: an RSA-2048 certificate on an undescribed host is Medium, assumed `confidentialityYears`, `exposure` and `purpose`.
  - At 5 years it is High, and only `purpose` is assumed, because the signature's reach no longer decides it.
- **Each assessment records** the rule, the ruleset release and digest, the policy version, the context revision, the context used (defaults filled in), reasons, missing facts, citations, recommendations and deadlines. Its JSON has no nulls, and the same inputs give byte-identical output.
- **Decisions that add to the piece's text** (for the owner to confirm):
  1. `knowledge.Lookup` now stamps `RulesetVersion` and `RulesetDigest` on its `Result`, so `Assess` keeps the requested signature. The ruleset format did not change.
  2. Vulnerable uses for `hashing`, `protocol` or `other` purposes are Medium (rule 6), not Unknown. Unknown ranks below Low, so a vulnerable key would otherwise be listed under safe ones.
  3. `Assess` returns an error for a context value outside its vocabulary or range (years 0 to 200, revision 0 or more) and for a Policy not built by `PolicyV1`. An empty field means unknown.
  4. Sensitivity is recorded, but no v1 rule uses it.
  5. **Deadlines** (owner, 2026-12-14: say when each use will be deprecated):
     - every vulnerable use that is still classically acceptable lists NIST's "deprecated after 2030" and "disallowed after 2035" (IR 8547 Tables 2 and 4);
     - it also lists the US federal move-by dates for its purposes: key exchange by 2030-12-31, signatures by 2031-12-31 (IR 8547, citing OMB M-26-15). A use of unknown purpose gets both;
     - uses that are already weak get none, since they are past them;
     - deadlines never change the tier, so results do not change with the calendar.
  6. Sort order within a tier is `SortKey` plus `Compare`, a list of facts rather than a number.
- **Tests**:
  - the owner's acceptance table;
  - every policy row on hand-built answers;
  - every combination of unknown and set context values (625);
  - bad-input refusals;
  - slice ownership; no nulls in JSON;
  - deadlines; the sort order, one field at a time;
  - properties over 3,000 random samples: byte-identical output; raising years, reach, criticality or sensitivity never lowers the tier; resistant and acceptable is always Low;
  - every baseline answer for 18 names × 4 kinds × 10 purposes × 10 sizes ranks, and nothing vulnerable or weak ranks below Medium.
- **Results**:
  - statement coverage: `internal/assessment` 100%, `internal/knowledge` 100%;
  - mutation (gremlins): 33 killed, 1 survivor, 97.06%. The survivor turns `<` into `<=` in `Tier.above`, which only differs for equal tiers, where either choice keeps the same top tier;
  - gremlins also reports 4 mutants "not covered" in `compareBits`, which Go's coverage counts as covered; the sort tests exercise every branch;
  - `internal/assessment` is added to the weekly mutation workflow.

## Owner answers after piece 2

- **3DES stays `deprecated`** (owner, 2026-12-14). SP 800-131A Rev. 2 says three-key TDEA encryption is "Disallowed after 2023". The owner keeps `deprecated` because "broken" would suggest a different meaning. The priority is High either way (policy rule 1). No rule changes.
- **US federal deadlines** (owner, 2026-12-14): shown on each finding, never used to rank. Built in piece 2.
- **NIST only** (owner, 2026-12-14): rules keep citing NIST alone, and NIST's "not approved" is the stated basis for MD5. RFC 6151 (MD5) and RFC 7465 (RC4) are listed in RULE_SOURCES.md as further reading, not citations. They are named by title only, because rfc-editor.org is not reachable from this environment, so their text was not checked.
- **Piece 2's four added decisions are approved** (owner, 2026-12-14):
  - vulnerable uses for other purposes rank Medium;
  - invalid context is refused;
  - sensitivity is recorded but not yet used;
  - each lookup names its ruleset.
- **Standing direction** (owner, 2026-12-14): Claude may apply its own recommendations without waiting for the owner, whether or not the owner is present. Each is recorded here so the owner can review or reverse it. This does not cover approving or merging pull requests, which stay with the owner.

## 2026-12-16 · Worker compatibility

R6. Updated workers take a shared lock on the active assessment basis through batch commit and reject incompatible digests or policies. Startup permits initialization, the current basis and the reviewed 2026.12.1 to 2026.12.2 transition only. Stop all pre-guard worker binaries before switching, since those binaries cannot enforce the guard. Review allowed transitions with each future rules release. This does not implement signed activation or authorized rollback.

## M4 piece 3a: priorities in the database and the API

- **What it does**: the worker ranks findings with the piece 2 engine and stores the result; operators describe each host; the API lists, filters, sorts and counts findings by priority. The console (piece 3b) comes next.
- **Host context**: four columns on `asset` (sensitivity, years of secrecy, exposure, criticality) and a revision. Every value starts `unknown` (years `null`), so an undescribed host keeps piece 2's defaults and its findings say what was assumed.
  - `PUT /v1/assets/{assetId}/context`, operator role, CSRF through the console session, audited as `asset.context` (allowed, denied and failed).
  - All five fields are required; the decoder refuses anything else with `invalid_request`.
- **Stored assessments**: `finding_assessment` holds one row per finding:
  - the assessment JSON as the engine returned it (an object, at most 32 KiB);
  - the four sort positions and the key size;
  - the facts it was ranked from, the ruleset digest, policy version and context revision.
  - The database checks every column's range, so a stored row always reads back.
- **Decisions that add to the piece's text** (applied under the standing direction; for the owner to review):
  1. **Stored positions are not a score.** The row keeps `SortKey.Positions()`: four small numbers, each a place in one fact's own order (tier, reach, criticality, purpose). They are only compared, column by column, and never added or weighted. They exist so the database can sort and page.
  2. **What ranks a finding again**, and nothing else:
     - its facts change (the projection sets the mark only when `fact_digest` changes, so a rescan that sees the same thing costs nothing);
     - its host's context changes;
     - the worker starts with a ruleset digest or policy version that differs from the recorded one (`assessment_basis`).
  3. **Facts outlive evidence.** Retention removes observations; the facts used are kept on the assessment, so a later context change still ranks the finding correctly. A finding with neither is Unknown, with every missing fact named.
  4. **Not yet ranked sorts last.** `sort=priority` puts findings with no assessment after Unknown, and `priority=pending` selects them. A finding waiting to be ranked again shows its previous assessment with `rankingPending: true`; nothing is hidden while the worker catches up.
  5. **A context revision must be the next number.** The same revision with the same values is a replay; a lower or equal one with other values is `context_revision_stale`; a gap is `context_revision_conflict`. This matches scope revisions and stops two operators overwriting each other unseen.
  6. **The planned `Assessment` schema in the OpenAPI file now matches what is returned.** It had `observationId` and `policyId`; assessments are per finding and carry `policyVersion`. The planned per-observation endpoint keeps the schema's name.
  7. **Ranking runs after projection**, in batches of 500, each one transaction with `FOR UPDATE SKIP LOCKED`: several workers never rank the same finding twice or wait on each other, and a failed batch leaves its findings marked.
- **Nothing new leaves the collector or the server.** Ranking reads only sanitized facts already stored; the assessment adds rule codes, citations and dates from the built-in rules.
- **Tests**:
  - store: revisions, replays, refusals and their audit; marks only on changed facts, one host's context or a new basis; batches, limits and `SKIP LOCKED`; ranking after evidence is gone; every database refusal is reported and leaves nothing half done; a corrupt stored assessment is an error; the database checks the vocabulary;
  - listing: the priority sort against `assessment.Compare`, paging two at a time across ranked and unranked findings, the filter, the summary, cursor bounds (fuzz seeds for the new cursor too);
  - contract, HTTP (roles, audit of denied and failed writes, media type, size), OpenAPI drift, and the worker (ranking in its loop, basis recorded once, refusal to start without rules or without a basis).
- **Results**:
  - race detector, shuffled, three runs: pass;
  - coverage: shipped Go 91.20%, changed lines 97.7% (296 of 303);
  - golangci-lint, staticcheck, vet, gitleaks, Semgrep: clean; `make lint` passes up to hadolint, which needs Docker (not available in this session; no Dockerfile changed);
  - mutation, `internal/assessment`: 44 killed, 1 survivor, 97.78%. A new test pins the year bounds on one row at a time, killing a mutant that policy v1's row order hid (at exactly 5 years the High row matches first). The survivor is piece 2's equivalent `Tier.above` mutant;
  - gremlins' `--diff` mode skipped every mutant here, so the runs cover whole packages.
  - mutation, `internal/inventory`, whole package, on GitHub's runners (Mutation workflow run 49246572484, on this branch): 451 killed, 29 survivors, 7 timed out, 58 not covered; efficacy 93.96% (floor 80%). A local run could not judge it: with three DB-heavy test runs at once on this machine, every mutant exceeded gremlins' time budget.

## Host scan guidance and findings filters

The first unfiltered page for one host explains the latest scan and links
to that host's findings. Partial and empty reports call out coverage.
Operators can reset individual filters and bookmark the existing fragment
without writing a second copy of searches to browser storage.

## Item 17: stuck and dropped scans (collector health)

- **What it does**: each collector has one state, worked out by one rule (`internal/collectorhealth`) that the API, the console, `quantumradar doctor` and System health all use. Worst first:
  - `refused`: suspended, revoked, or its certificate was refused;
  - `dropping`: scans removed unsent in the last 7 days;
  - `never_connected`;
  - `offline`: not heard from for 24 hours;
  - `late`: not heard from for 30 minutes, two missed 15-minute runs;
  - `behind`: scans waiting to send;
  - `healthy`.
  - The console shows the state as a chip. A collector's Details drawer gives the problem in one sentence, what Quantum Radar is already doing, and one next step: a command with Copy, a link, or Reactivate after Confirm. Unknown codes are shown as they are.
- **Fix A: the heartbeat** gains `scansWaiting`, `oldestWaitingAt`, `scansDropped` (count plus at most 20 reasons: expired, damaged, refused) and `lastError` (one of 7 fixed codes). All are optional and bounded, and out-of-bounds values are refused with 400.
  - Migration 0008 stores the backlog on `collector` and drops in `collector_drop`, pruned after 7 days.
  - An old-form heartbeat is still accepted; it clears the backlog to unknown.
  - Against an old server that refuses the new form, the collector resends the old form and logs this once (a marker file in its state).
  - The collector keeps a drop log under its state and clears it only by what an acknowledged heartbeat reported.
- **Fix B: the API**: `GET /v1/collectors` returns `state` and the new fields, and takes `?state=` (a comma list, or `attention`). `GET /v1/collectors/summary` counts collectors by state. Both are operator-only and audited.
  - Home and Fleet show "N collectors need attention" with Open Collectors, which links to the filtered list.
- **Fix C: doctor and System health** gain a `collectors` check. It warns when a waiting scan is within 2 days of expiring, when waiting scans pass 80% of the default spool, or when a collector dropped scans in the last 7 days. It also warns for offline, late and never-connected collectors. Each warning names up to 5 hosts, and its `link` opens Collectors filtered to them.
  - The 5 days and 80% come from `SpoolRetention` and `DefaultSpoolLimit`.
- **Fix D**: Late is 30 minutes and Offline 24 hours, in one place. The console no longer computes Online/Offline itself (it used 1 hour).
- **Decisions that differ from the item's text** (for the owner to confirm):
  1. **Order.** Offline and Late rank above Behind, so a silent host is not reported as merely behind. The item listed Behind before Offline.
  2. **Never connected.** The next step is `sudo systemctl enable --now quantumradar-collector.timer`, then `collector check`, not the install command. An enrolled collector already has its certificate. A fresh install command would need a new enrollment, and the console cannot know whether the files are still on the host.
  3. **Scans dropped.** The next step is `collector check`, then `sudo systemctl start quantumradar-collector.service` to scan now, with a link to the host's scans. The console has no rescan button.
  4. **Where the limits live.** `DefaultSpoolLimit` and `SpoolRetention` moved to `internal/contracts`, and `internal/agent` re-exports them. Importing `internal/agent` from `internal/doctor` or `internal/collectorhealth` would make an import cycle (agent's tests import httpapi, which imports doctor).
  5. **`collector check` now sends a heartbeat** and acknowledges drops, so running it updates the console. It still changes no scans or settings.
  6. **After a transient failure** a run tries one quiet heartbeat (one attempt, no retries, no diagnostic), so the console can show Behind. A refused collector sends none.
  7. **Doctor** also warns for offline, late and never-connected collectors. It ignores suspended and revoked collectors, which an operator chose.
  8. **Fixed an existing bug**: a heartbeat that named no scan cleared the collector's last scan. It is now kept.
  9. **Filtering** runs in Go over keyset batches of 500, because the state depends on the time. The summary reads all collectors in batches.
  10. **Migration number**: PR #61 merged first with migration 0007, so this one is 0008.
- **Tests**:
  - unit: heartbeat validation, with fuzzing (`FuzzHeartbeat`); state rule boundaries (100%); the drop log (bounds, ack, damaged-log reset, lock); failure codes; legacy fallback;
  - integration against PostgreSQL: migration and CHECKs; storage of old and new form; 7-day drops and pruning; filter and pagination across batches (1,200 collectors); the summary; the doctor check boundaries (5d+1m warns, 4d23h does not; 214748365 bytes warns, 214748364 does not; drops at 6d warn, at 7d+1m do not);
  - API contract: OpenAPI drift; role matrix with denied audits; `invalid_filter` and `invalid_query`; out-of-bounds heartbeats refused over mutual TLS;
  - collector commands against a real server: `check` reports the spool and tells the server; an expired scan is reported once; a deferred heartbeat stays quiet;
  - console: chips, sentences and next steps for every state; Copy; Reactivate with Confirm; filter from the link; Home and Fleet counts; System health links (only console routes);
  - e2e (`e2e/tests/collector-health.spec.ts`): a real collector on the CI runner, behind a relay the test stops and starts. It goes Never connected → Behind → Healthy → Refused → (Reactivate) Healthy → Scans dropped, then System health warns and Home counts it. One screenshot per state is uploaded as the `collector-states` artifact. Late and Offline need 30 minutes or a day of silence, so they are covered by unit and integration tests only. The e2e test has one waiting scan; "3 waiting scans" is covered by the integration and console tests.
- **Results** (local):
  - Go, race and shuffle, 3 runs: pass;
  - shipped code 91.28%, changed lines 93.8% (559 of 596);
  - console statements 97.8%, branches 91.2%;
  - golangci-lint, staticcheck, gitleaks, Semgrep, actionlint and zizmor: clean;
  - gremlins on `internal/collectorhealth`: 2 killed, 0 lived. It reports 18 mutants "not covered", which Go's coverage counts as covered (100%); this is the same quirk as in piece 2.
  - The e2e test needs Docker and runs in CI only.

## M4 piece 3b: priorities on screen

- **Findings page**:
  - a Priority column first: High, Medium, Low or Unknown; "assumed" when it rests on a default (hover names the facts); "updating" while a newer ranking is on its way; "Not ranked yet" before the first;
  - priority cards (High, Medium, Low, Unknown) that filter; a "Not ranked yet" card only while the worker catches up;
  - a Priority filter and a Priority sort.
- **Details drawer**, Priority section first:
  - quantum exposure and strength today in words. A resistant use reads "Resistant under current NIST standards, as of rules <release>";
  - why (each reason in a sentence), what to move to, the NIST and US federal deadlines as calendar dates, with "Deadlines are shown for planning. They never change the priority.";
  - what was assumed, pointing operators to Fleet; what would help to know; the NIST sources as links; and which rule, rules release, policy and host revision decided.
- **Fleet**: a "For ranking" column, and "Describe for ranking" in each host's Manage drawer: reachable from, criticality, sensitivity and years of secrecy, each allowing "not known". Each save sends the next revision; a stale save is explained in words. CSRF as for every console write.
- **Decisions** (applied under the standing direction; for the owner to review):
  1. **The findings list opens sorted by priority**, High first, instead of by host name. The other sorts stay one click away, and links that name a sort keep it.
  2. **Advice is shown only for the uses the finding has.** The rules list advice per use (an RSA rule advises for signatures, authentication, key transport and encryption); a certificate shows only its own uses. A use that is not known shows all of it. The same sentence for two uses is said once.
  3. **Colour only repeats the word.** Badges carry the priority's name; Unknown and Not ranked yet are dashed and muted, so they never read as safe.
  4. **Every code has a plain sentence**, written from the rules and `docs/RULE_SOURCES.md`; a code a newer server adds is shown as it is, never hidden.
  5. **A host value the console does not offer stays selectable** in the form, so saving never changes it silently.
- **Tests**: console unit tests for the list, cards, filter, sort, drawer (including unknown codes, resistant wording and filtered advice), the Fleet form (revision, bounds, refusal) and every wording helper. The browser test against the real worker now waits for a ranked finding and checks the drawer's Priority section.
- **Results**: console 86 tests pass; coverage 97.9% statements, 91.79% branches; typecheck, oxlint, Prettier and the production build pass.

## Managed host schedules and on-demand scans

- Owner requested selectable scan intervals and Scan now. Migration 0009 preserves the old timing for unspecified intervals. Fixed slots use server time and optional daily UTC. A manual request changes plan eligibility without adding remote commands.
- Added validation, plan timing, operator access and console regression tests. The review workspace lacks the Go toolchain, PostgreSQL and Docker, and registry access is blocked. Full test execution and live enrollment remain pending.

## 2026-12-16 · Discovery and assessment corrections

The owner requested implementation of the enterprise review. R1–R3 and the first C1 fixture cover Go signing and RSA OAEP, digest normalization, explicit RSA establishment advice and AES alias sizes. Invalid or conflicting AES facts now return Unknown. An explicit zero is invalid. An absent AES size is recorded as missing evidence. Baseline 2026.12.2 changes the digest to request reassessment. Existing observations without call purpose need a fresh scan. Validate with Go CI before merging. No migration or automatic remediation.

Projection distinguishes explicit signature and encryption uses within a source file. Repeated calls with the same purpose stay grouped. On upgrade the first complete scan may retire a previously unqualified call and create purpose-specific findings. Historical observations are unchanged.

## Combined review of scheduling and enterprise fixes

PR 67 includes the changes from PRs 68 through 74. Review migration 0009,
fixed UTC slots, manual retries, and stale form protection together.
Stop older worker binaries before starting the updated worker. Rescan
source assets to collect purpose evidence. The weekly rehearsal and
release environment protections require separate operational verification.

### Review follow-up for PR #67

- Keep check-ins separate from full scans. The managed collector drains queued uploads, fetches plans and reports health. Local policy skips future plans. A longer check-in interval delays manual requests and health updates.
- Added coverage for invalid IDs and schedules, missing scopes, permissions, revision replay and conflict, repeated requests, incomplete results and missed 12-hour slots. Simplified Fleet submission and rendering.
- Initial CI passed Go, console tests and quickstart. The title, formatting and changed-line coverage needed fixes. Local Go, PostgreSQL and Prettier were unavailable for the follow-up. Verify the new commit in CI before merging.

## Fix-first PR 1: CI (F1 fuzz on main, F2 daily vulnerability watch)

Owner's list of 2026-12-14; grouping into four PRs per the owner's coding principle of 2026-12-15.

- **F1. Fuzz failure on main after #60** (CI push run on 8bf8d47, job "2 · Test · Fuzz"):
  - `FuzzDecoders` found a scan start with `"revision":0` that `DecodeScanStart` accepts. The fuzz check required revision ≥ 1.
  - **Old behavior**: the published contract says a scan start's revision is 0 to 100000000 (OpenAPI `ScanStart.revision`, `minimum: 0`). Scope writes accept 0 too, and the database allows it (`revision >= 0`). The decoder followed the contract; the fuzz check did not.
  - **Fix**: the check now uses the contract's bounds (0 to 100000000). The decoder is unchanged. The crashing input is kept as the regression seed `testdata/fuzz/FuzzDecoders/scan-start-revision-0`; it fails on the old check and passes on the new one.
  - **For the owner**: whether revision 0 should exist at all is a contract question. Forbidding it would change the wire contract for scopes, plans and scan starts together, so it is not done here.
- **F2. Daily vulnerability watch red since Dec 12**:
  - Cause: only the "Dependency vulnerabilities and licenses" job, in its tools scan (`scripts/ci/osv.sh --tools`). Old pinned dependencies of the build tools had 45 advisories; what ships was clean.
  - **Fix, by upgrade**: gitleaks's module (brotli, klauspost/compress, rardecode, xz, x/crypto, x/sys, x/text, with mholt/archives 0.1.5 for the new rardecode API), x/net in `tools`, otel, x/crypto and x/net in `tools/osv`, x/net in `tools/goreleaser`. Each tool still builds; gitleaks still scans this repository with no leaks.
  - **Fix, by recorded exception** (no installable fix exists): each entry in an `osv-scanner.toml` beside its lock file, with the reason, and expiring on 2027-03-16 so the scan fails again then and the entry is reviewed.
    - `github.com/blakesmith/ar` (GO-2026-6905, GO-2026-7043): no fixed version. The defect is in `Reader.Read`; GoReleaser reaches the module only through nfpm, which writes .deb files, and `.goreleaser.yaml` builds none.
    - Semgrep's `mcp` (5 advisories) and `wcmatch` (1): semgrep 1.189.0, the newest, pins `mcp==1.29.0` and `wcmatch~=8.3`. The mcp advisories are in its HTTP transports and OAuth, which `semgrep --test` and `semgrep scan` do not start. The wcmatch one is slow matching of crafted file names; only this repository's own paths are matched, under a job time limit.
  - The workflow itself is unchanged.
- **Tests run**: the regression seed fails before and passes after; `go test -race -shuffle=on -count=3 ./internal/contracts`; every fuzz target for 10 s, and `FuzzDecoders` for 30 s; `go mod tidy -diff` for every tool module; gofmt, go vet, golangci-lint. OSV-Scanner against the OSV offline database (api.osv.dev is not reachable from this environment): tools scan 45 advisories and exit 1 before, "No issues found" and exit 0 after; shipped scan clean.

## Fix-first PR 2: purpose, key sizes and TLS wording (F3 to F6)

Owner's list of 2026-12-14, grouped per the owner's coding principle of 2026-12-15. Each defect was reproduced on main (36351c1) before the fix.

- **F3. The purpose a call shows reaches the advice** (review R1):
  - **Old**: the Go detector reported `rsa.EncryptOAEP` and `rsa.SignPSS` as bare "RSA" calls. Both were ranked as "purpose unknown" and shown all four kinds of advice.
  - **New**: the Go, Java and Python detectors report the purpose each call shows:
    - RSA-OAEP, `Cipher`, `AESGCM`: encryption;
    - PSS, PKCS #1 v1.5, `Signature`, ECDSA and Ed25519 sign or verify: signature;
    - `hashlib`, `MessageDigest`, `md5`/`sha1`: digest;
    - key generation, `KeyPairGenerator` and every import: none, so purpose stays unknown.
  - The purpose is stored on the observation, used at ranking and at reranking, and shown in the console.
  - With an internal host and the key size unknown:
    - EncryptOAEP is High at 10 and 5 years of secrecy, Medium at 4;
    - SignPSS is Medium;
    - each gets only its own advice;
    - an import alone stays "purpose unknown" (Medium, all advice, purpose named as missing).
  - The console describes ML-KEM as key establishment: "ML-KEM sets up a shared key; it does not encrypt data itself, so encrypt the data with a symmetric cipher such as AES-256."
- **F4. One versioned purpose table at the wire boundary** (R2):
  - `knowledge.PurposeTableVersion` "1" converts the wire's purposes to the rules' purposes:
    - `digest` becomes hashing;
    - `key_establishment` is key transport for RSA (SP 800-56B) and key agreement otherwise;
    - the rest map to themselves.
  - Old collectors send the same words, so they keep working. A word outside the table is Unknown with `unrecognized_purpose`.
  - The table's version is recorded on each assessment. It is part of the ranking basis, so a table change re-ranks every finding.
  - **Old**: RSA with purpose `key_establishment` or `other` got an empty advice panel.
  - **New**: every algorithm, wire purpose and key size gets advice, or a stated reason. A vulnerable or weak use with no advice for its purpose says `no_advice_for_purpose` and names the purpose as missing.
- **F5. AES keeps its key size** (R3):
  - Rules release 2026.12.2, schema 2:
    - an alias may state its key size (aes128-ctr is 128);
    - `keySizes` lists AES's only sizes, 128, 192 and 256 (FIPS 197).
  - One shared path in `Lookup` serves host configuration, repository configuration and reranking from stored facts.
  - **Old**:
    - aes128-ctr lost its size (rule `aes`, no advice);
    - AES-255 and AES-64 were rated acceptable;
    - aes128-ctr with 256 bits passed silently.
  - **New**:
    - aes128-ctr is 128 bits, "as the algorithm's name states", with the long-term-secrecy advice;
    - 64 and 255 are Unknown, `unsupported_key_size`;
    - a name and a size that disagree are Unknown, `key_size_conflict`;
    - an AES of unknown size names the key size as missing.
  - The golden test that accepted AES-255 now expects Unknown.
- **F6. A TLS version alone is not called safe** (R4):
  - **Old**: TLSv1.2 and TLSv1.3 were Low with "Not vulnerable to a quantum computer". Every vulnerable, still-acceptable use showed the US federal 2030 and 2031 dates.
  - **New**:
    - Low, with the reason "Version recorded. Key exchange and authentication still need verification." and a neutral tooltip;
    - the key exchange and the authentication are named as missing.
    - The federal dates are no longer given: they bind only designated US federal systems, and no host can be designated yet.
    - NIST's 2030 and 2035 dates remain. Deadlines still never change the tier.
- **Decisions** (applied under the standing direction; for the owner to review):
  1. **Detector versions stay at 1.** The removal gate works per detector version. Bumping would leave every old, purpose-less finding unremovable. At version 1, the next complete full scan retires them, and the new findings, keyed by purpose, replace them.
  2. **`key_bits` stored with an assessment stays the evidence's own size**, not the one from the name. Reranking after evidence retention then sees the same facts, including a conflict. Side effect: a size known only from the name sorts as "size unknown" within its tier.
  3. **Policy stays version 1.** Tiers are unchanged; only the reason for a protocol version alone is new. The rules digest changed, so every finding is ranked again.
- **Flagged for the owner (leans toward an assumption)**:
  - Java `Cipher` is reported as encryption, although a `Cipher` in wrap mode transports a key. Both are in the same key-exchange group of Policy v1, so the tier is the same; only the advice wording differs.
  - Adding a "designated US federal system" fact to the host description would bring the federal dates back where they apply. That is a new host field, so it is not done here.
- **Tests**:
  - new: rules (purpose table, the advice-or-reason sweep, AES sizes, TLS missing facts); engine (the F3 acceptance at 10, 5 and 4 years, size from the name, TLS, no federal dates); detectors (Go, Java and Python purposes, wire mapping); PostgreSQL (ingest, worker, read model and reranking with no rescan); console (ML-KEM wording, neutral Low, key size row, new reasons).
  - A probe on main printed each old behavior above; the same probe on this branch prints the new.

## PR #67 integration with #76

Keep the schema 2 baseline and its checksum from #76. The rules resolve key sizes from aliases and retain the AES-256 recommendation for 128-bit and 192-bit keys. The console keeps separate guidance for TLS versions and key transport. Workers now compare the same policy and purpose table versions during activation and batch processing.

## Fix-first PR 3: host details form (F7)

Owner's list of 2026-12-14, PR 3 of 4. Console only: no server, rules, AES, purpose or golden-test code changes.

- **After #67 merged** (merge of main into this branch): #67 had added a first version of this form's revision check (draft revision kept; Save disabled when the list shows a newer one; a one-line summary of the saved values; "Discard draft and load saved values"). This PR replaces it with the version below. The differences on main as merged: a refused save could be sent again before the list caught up (the server refused it again, so nothing was overwritten); the saved values were one summary line, not beside the draft; sensitivity read "Sensitivity does not affect priority under policy 1." instead of the owner's wording; defaults stayed in the paragraph. #67's link "Check updated priorities for this host" after a save is kept, and its console test now follows the new flow: no second save after a refusal, a reload before the list catches up keeps the draft and its revision.

- **F7a. A draft is bound to the revision it started from**:
  - **Old**: the form sent the list's *latest* revision plus one, not the revision the draft began at. The server refused the first stale save correctly (`context_revision_stale`), but the refusal reloaded the list, so the next click sent the new revision plus one and overwrote the other operator's values without showing them. A probe at a8eaa5f: draft at revision 0, another operator saves revision 1 (sensitivity high, 7 years, internal), the draft's save is refused, a second click sends revision 2 with sensitivity unknown, years empty, reach unknown, and is accepted.
  - **New**:
    - The save is the draft's starting revision plus one.
    - When a newer description is saved (the server refuses with 409, or the list reloads with a newer revision before any save), the form shows a panel "Someone else saved this host's description": a table of the saved values (with their revision) beside the draft, changed rows in bold.
    - Save is disabled and a submit sends nothing until "Reload the saved description", which replaces the draft with the saved values at that revision. The operator then makes the change again. There is no automatic or blind retry.
    - If the list has not caught up with a refusal yet, the panel says so without values; reloading reads the list again.
    - A refusal that is not a revision conflict (for example a failed security check) stays an ordinary error and may be retried at the same revision, which the server treats as a replay.
  - The server's revision check is unchanged; it was already correct.
- **F7b. Sensitivity and defaults in words**:
  - **Old**: Sensitivity said "How sensitive is the data it handles?", though Policy v1 does not read it. The defaults were one paragraph above the form.
  - **New**: Sensitivity says "Recorded for reference. Does not affect Policy v1." Each field states its default beside it, from Policy v1: reach "If not known, ranking assumes the internet can reach it"; years "If empty, ranking assumes 2 years"; criticality "If not known, nothing is assumed: internet-facing signatures stay Medium".
- **Tests**:
  - Console (written first; the three new tests failed at a8eaa5f and pass now): a stale save is refused, both versions are shown, Save is disabled, nothing more is sent, and after a reload the next save is revision 2 on the saved values; a newer revision noticed on a list reload blocks the save before any request; the sensitivity wording and inline defaults; a non-conflict refusal stays an error and retries at the same revision.
  - Browser (`e2e/tests/host-details.spec.ts`, two browser contexts with separate sessions and CSRF tokens, in the required Stage 6 job): A saves; B's stale save is refused; B sees A's years beside its own; Save is disabled and exactly one PUT was sent; after reloading, B's second save is the refused revision plus one; A then sees B's value; axe checks the drawer with the panel open. Docker is not available here, so this test runs in CI only.
  - Results: console 105 tests pass, three times shuffled; coverage 98.02% statements, 91.95% branches (FleetView 89.52% branches, up from 88.29%; its uncovered lines are outside this change); typecheck, oxlint, Prettier (console and e2e) and the production build pass.

## Fix-first PR 4: golden fixture manifest (F8)

Owner's list of 2026-12-14, PR 4 of 4. Started after #67 merged. Tests, test data, CI wiring and docs only: no product code changes.

- **What it is**: `internal/golden/manifest.json`, 87 reviewed cases, one or more per rule in `internal/knowledge/baseline.json` (a test fails if a rule has none). Each case gives the evidence, the host description it is ranked under, the standards it rests on, a sentence saying why, and the expected rule ID, exposure, classical status, priority, purposes (and whether they were assumed), key size (and whether it came from the name), advice, missing facts and assumed facts. The expected values were written from NIST standards (FIPS 180-4, 186-5, 197, 202, 203, 204, 205; SP 800-52, 800-56B, 800-131A, 800-208; IR 8547), with IETF RFCs as pointers only, the owner's rulings and Policy v1; they were never generated from the code under test. `/internal/golden/` is in CODEOWNERS, so a change to an expected value needs the owner's review.
- **Where it runs** (all in the required aggregate):
  - Engine (`internal/golden/engine_test.go`): the rules' lookup and Policy v1 for every case.
  - Detector (`internal/golden/detector_test.go`): a Git commit of `internal/golden/testdata/repo` (Go, OpenSSH and nginx files) is scanned with a locator key; each of the 14 fixture cases must be reported at its file and line with exactly its evidence, after the wire mapping.
  - Server pipeline (`internal/httpapi/golden_test.go`, PostgreSQL): every case that can travel the wire (86; SHA-512/224 cannot, because of the `/` in its name) is uploaded over mutual TLS by an enrolled collector, projected and ranked by the worker's own steps, then each host description is set through the operator API (`PUT /v1/assets/{id}/context`) and the findings are read back through `GET /v1/findings`.
  - Browser (`e2e/tests/golden.spec.ts`, Stage 6): the fixture commit is scanned by the scanner image (no network, read-only, only the scope's source key), uploaded with `collector source-upload`, and each fixture case is checked through the console's API and its drawer (rule, priority, key size). The workflow now builds the scanner image and passes `QR_E2E_SCANNER_IMAGE`; a missing image or collector fails the test, never skips it. Docker is not available here, so this layer runs in CI only.
- **Guards proven by mutation** (each change made, the tests run, then reverted):
  - Dropping the OAEP purpose (`EncryptOAEP` with no purpose in `internal/discovery/source/go.go`): the detector layer fails (`rsa.go:11: no observation of … Purpose:encryption`).
  - Dropping the key size from the `AES-128`, `AES-192`, `AES-256` or `aes128-ctr` alias (with the ruleset digest re-pinned so the pin does not mask it): the engine and pipeline layers fail on rule, key size and advice. The first run found that no case named `AES-128` directly, so the gap went unnoticed; three by-name cases were added.
- **Results**: engine, pipeline and detector layers pass every case. Race-enabled, shuffled, three runs. The golden package has 100% statement coverage, including a refusal test for each manifest rule. `make lint` passes except hadolint, which needs Docker; the Dockerfile is unchanged.
- **Owner decisions and open items**:
  1. **Hybrid key-establishment advice (interim ruling, issue #81).** The rules advise "ML-KEM, ML-KEM-768+X25519" for 13 key-establishment cases (DH, ECDH, X25519, X448 and EC of unknown use). ML-KEM-768+X25519 is an IETF hybrid, not a NIST standard, so the manifest first expected ML-KEM only and those 13 cases failed (CI run on e8f86d5: 13 Go cases, 2 of them also in the browser test). Owner, 2026-12-16: keep the hybrid for now and revisit. The 13 expected answers now include it, each citing the interim ruling; the final call is tracked in #81.
  2. **sntrup761x25519** is rated resistant, but NIST does not cover sntrup761. Flagged, not changed: the manifest follows the current rule.
  3. **nginx `ssl_protocols`** travels the wire with purpose `other`, because the wire has no protocol purpose. Flagged, not changed.
  4. **Advice format**: rules for a single use (DSA, ECDSA, EdDSA, DH, ECDH, X25519, X448) give advice with no purpose tag, meaning any use; the manifest writes it the same way. A format convention, not a change of substance.

## Rules PR 1: ratings from four sources (NIST and IETF data)

Owner's spec "rules from four sources" (2026-12-15) and the quote ruling of 2026-12-16. PR 1 of 3: engine, NIST and IETF data, storage, API, scanner fixes and golden answers. The console (PR 2) starts after this merges; BSI and UK NCSC data are PR 3.

- **Engine**: ruleset schema 3. Each rule lists one rating per authority (NIST, IETF, BSI, UK NCSC, in that tie-break order), each resting on an exact quote from a named source, with optional support quotes, a dated note (`until`) and a free `note`. The headline is the strictest known rating; on a tie the earlier authority names it; unknown ratings name their missing facts and never set the headline. New classical value `disallowed`. The loader refuses: an unknown authority, a URL off the authority's hosts, a draft as a basis, a quote not in plain text, an unknown rating without missing facts, an unused source, and a deprecated, disallowed or broken headline without advice.
- **Policy v2**: row 1 ranks disallowed High, like deprecated and broken. The version bump, with the new ruleset digest, ranks every finding again.
- **Storage and API**: migration 0011 adds a headline sort column (4 broken to 0 unknown) and its index; `sort=rating` sorts by it. Findings return headline, ratings and the text of every quote they cite, joined from the ruleset the assessment used (none when that ruleset is no longer loaded).
- **docs/RULE_SOURCES.md** is generated from the data (`go run ./internal/knowledge/rulesources`); a test fails when it is stale. CODEOWNERS names it and the baseline files.
- **Scanner (S1, S2)**: the OpenSSH Ciphers and KexAlgorithms allowlists and the nginx and OpenSSL protocol allowlists now hold the legacy names the rules rate (arcfour, 3des-cbc, aes*-cbc, diffie-hellman-group1-sha1 and the other RFC 9142 names, the NIST-curve ML-KEM hybrids, SSLv2, SSLv3). Before, a server allowing them looked clean. Still an allowlist: an unknown name only marks the file partial. Tests written first and seen failing.
- **Golden answers**: 108 cases (21 new). Every changed answer matches the spec's table; the PR lists each, old and new. Each case now also checks headline, every authority's rating and the reasons the spec requires.
- **Decisions taken here, for the owner's review**:
  1. A SHA-1 with no use seen (rule `sha-1-use-unknown`) has purpose "unknown", not an assumed "hashing": its NIST rating is "can't tell: needs usage", and assuming a use would contradict it.
  2. DSA and X25519/X448 rest their quantum exposure on IR 8547's general Shor sentences (sec. 2.1.1, 2.1.2), which name neither directly.
  3. ML-KEM with P-256 and P-384 are rules of their own (beside ML-KEM-768+X25519), so each carries its own IETF basis.
  4. The gss-* key-exchange names are in the rules but the scanner does not read GSSAPIKexAlgorithms yet.
  5. SHA-1 (hashing) and the SHA-224 family keep their "move to SHA-256 or SHA-3" advice while rated acceptable.
  6. The hybrid key combiner is not checked; the owner may choose "unknown, needs key combiner".
  7. Every IETF title, category, section and quote was checked against the RFC text on 2026-12-17. One fix: RFC 10042's title is "Post-Quantum/Traditional Hybrid Key Exchange with the Module-Lattice-Based Key-Encapsulation Mechanism for Use in SSH". The RFC 6151 HMAC-MD5 phrase stays with its ellipses, as the owner asked; the whole sentence is "It is not urgent to stop using MD5 in other ways, such as HMAC-MD5; however, since MD5 must not be used for digital signatures, new protocol designs should not employ HMAC-MD5."

## Rules PR 2: ratings in the console

Owner's spec "rules from four sources", PR 2 of 3, started after #83 merged. Console only, plus one summary count it needs; the rules data is unchanged.

- **Findings list**: a Rating column shows the headline and the source that set it ("Disallowed · NIST"). A finding whose sources need a fact shows "Can't tell" and names the fact; one no source rates shows "Not rated"; one not ranked yet shows "Not rated yet". The list now opens sorted by rating (most severe first, then priority); Priority stays a sort of its own and does not count as a filter.
- **Finding details**: "Why this rating" shows one badge per source in tie-break order (NIST, IETF, BSI, UK NCSC): the rating, "Not covered" when the source is silent, or "Can't tell: needs …". The badge that set the headline says so. Under each badge: the exact quote, the publication title with its category (and status when not final), the section, a link to the source (opened with `noopener noreferrer`), support quotes, the date a source sets (shown for planning, never used to rank) and any note. When the ruleset the finding was ranked with is gone, the drawer says the quoted text returns once it is ranked again.
- **Why this priority**: the panel keeps its reasons and now says the priority comes from the headline rating plus the host details. The old line calling "Broken" QuantumRadar's own assessment for MD5, RC2 and RC4 is removed: those ratings now rest on quoted sources.
- **Home**: a "Findings by rating" card counts current findings by headline (broken, disallowed, deprecated, acceptable, can't tell; not-ranked-yet only while the worker catches up). Without the count Home still shows its checklist.
- **Server addition (needed for the Home card)**: `GET /v1/findings/summary` gains `byHeadline`, always six counts in the order broken, disallowed, deprecated, acceptable, unknown, pending, read from the headline sort column added in #83. OpenAPI updated; test written first and seen failing.
- **Tests**: unit tests for each badge state (rated and setting the headline, rated, not covered, can't tell with and without named facts), the Rating column, the default sort, the quotes-unavailable message and the Home card. The Stage 6 collector journey (real nginx `ssl_protocols TLSv1`) now also checks "Disallowed · NIST" and the four badges; desktop viewport. Docker is not available here, so that layer runs in CI only.

## Console bug fixes: priority reason, concern counts, raw IDs

Owner's brief "console bug fixes, one PR" (2026-12-17). Console plus the server code behind it; layout and styling unchanged. `internal/knowledge/`, `internal/golden/` and `docs/RULE_SOURCES.md` are untouched (another PR changes them). Each fix had a test written first and seen failing.

- **Item 1, Why this priority**: the line under the badge showed the High tier's definition ("weak today, or open to a quantum computer…") whatever the reason. It now gives the reason that applies, from the policy's reason code: "High: NIST disallows it today." for TLS 1.0, the policy reason's words otherwise. The tier definition stays only in the badge's tooltip. F6 ("Version recorded…") still applies only to TLS 1.2/1.3; TLS 1.0 is High (disallowed) and never called safe.
- **Item 2, concerns**: `weak_key` and `legacy_algorithm` are now derived in one place (`internal/inventory/read.go`) from the stored assessment: `weak_key` when its reasons include `weak_key_size`; `legacy_algorithm` when the headline is deprecated, disallowed or broken for another reason. The filter, the summary tiles and the column use the same SQL, so tile counts equal the filtered list. A finding not ranked yet shows "not known yet", never "none". The old fixed name and key-size lists, and their parity test, are gone. Change to note: SHA-1 for hashing (acceptable) and SHA-1 of unknown use (can't tell) are no longer counted as legacy.
- **Item 4, names not IDs**: the header shows the display name, else email, else preferred username from the access token (`internal/oidc`, at most 128 characters, no control or format characters), else the subject. Migration 0012 keeps it on the cookie session; `/auth/session` returns `name`. The active-filter buttons name the host, algorithm, priority, concern and Show choice instead of IDs and codes, also after a reload. The algorithm list and chips use one display spelling (`TLSv1`), returned by the summary as `name`.
- **Item 3, demo scans always Partial (report only, no change)**: honest by design. The host walk never follows symbolic links and cannot read root-only files, and either marks the scan partial with an unknown total. Proposal awaits the owner.
- **Item 5, the doctor line on System health**: verified correct; no change.

## Quickstart: real setup only, a preflight check, and why a scan is partial

Owner's decision (2026-12-22): one path, no demo special case. The quickstart should run as a real install would, including on the owner's Mac.

- **Quickstart**: `docker compose up -d` now starts only QuantumRadar itself: PostgreSQL, the server with the console, a worker and Keycloak. The demo collector and its demo host are gone. The one-shot `seed` step is now `welcome`; it registers nothing and only prints where to sign in. Hosts are added from the console (Fleet, Add a host), as in production.
- **Preflight check**: `docker compose --profile preflight-check up -d` adds one host, `preflight-test-host`, in a container of its own, by the operator's steps: register the host and its scope, issue an enrollment, and enroll its collector. The collector then has its own client certificate, connects over mutual TLS and runs every 15 minutes (the systemd timer's default in `deploy/collector/install.sh`), scanning that container's `/etc`. It is opt-in, and uses the same server commands as the console's Add a host wizard.
- **Why a scan is partial**: the scan read API now returns `omissions`, the reasons the collector already sends and the server already stores (inaccessible, excluded, unsupported, budget, spool, unstable, cancelled). The console says them in words, for every scan, under the Partial chip in the scan list and the scan's details, and in the host's guidance line. For example: "Some items are never read, such as symbolic links and special files; some files could not be read." Test written first and seen failing (Go and console).
- **End to end**: CI starts the plain quickstart, checks that no test host exists, then adds the preflight check; the browser tests use the test host's findings and its named scan.

## Dependency updates of December 2026 (replaces Dependabot #87, #88, #38)

The three grouped Dependabot pull requests each failed CI. This takes every update that fits the project's policies and records why the rest wait.

- **Go (#88)**: golang.org/x/crypto 0.61.0, x/sys 0.51.0 and x/text 0.45.0 in the server; tool modules updated as Dependabot proposed. gremlins stays at 0.6.0: 0.8.0 needs Go 1.27, and moving `tools/go.mod` to Go 1.27 broke golangci-lint, which is built with Go 1.26.
- **npm (#87)**: Vitest and its coverage 5.1.2, Prettier 3.10.3, Playwright 1.66.0. **Vite stays at 7.3.8**: Vite 8 depends on lightningcss, licensed MPL-2.0, which is outside the license allowlist (MIT, Apache-2.0, BSD-2/3, ISC). **Owner decision (2026-12-22): stay on Vite 7 for now.** The license allowlist is unchanged, and Dependabot keeps skipping Vite 8 until this is revisited.
- **Images (#38)**: not taken. It moved to Node 25 and Java 22, neither a long-term-support line, and to Go 1.27.4, which Trivy flags with six HIGH standard-library CVEs fixed in 1.27.5. Go 1.26.12, already in use, has those fixes. **Owner decision (2026-12-22): stay on Go 1.26 for now.** Dependabot keeps skipping Go minor updates (patch updates within 1.26 still come) and gremlins 0.8 until this is revisited. **Superseded on 2026-12-24: see "Go 1.27" below.** Moving the images to Node 24 and Java 25 is still open.
- **Dependabot** now skips Vite 8, gremlins 0.8 and major image updates (and Go minor ones), so these pull requests do not come back. Digest and patch updates still come.

## Dependabot alerts dismissed (2026-12-22)

The owner dismissed seven alerts as "vulnerable code is not actually used". All seven are in CI-only tools; nothing in them ships.

| Alerts | Package | Pulled in by | Why it is not reachable | Why there is no update |
| --- | --- | --- | --- | --- |
| #22, #23, #24, #25, #26 (#26 High) | `mcp` 1.29.0 (pip) | Semgrep, `tools/semgrep/requirements.txt` | The flaws are in MCP's server and client transports. CI runs only `semgrep scan` over this repository; Semgrep's MCP server never starts. | Semgrep 1.190.0, the latest, still requires `mcp==1.29.0`. |
| #27 | `wcmatch` 8.5.2 (pip) | Semgrep | The ReDoS needs untrusted names; Semgrep matches only this repository's own paths. | Semgrep requires `wcmatch~=8.3`. |
| #20 (High) | `github.com/blakesmith/ar` (Go) | GoReleaser, `tools/goreleaser/go.mod` | The denial of service needs a crafted archive; GoReleaser reads only archives it builds from this repository. | No release since 2019. |

**New `wcmatch` advisory (2026-12-25, issue #98, alert #28)**: GHSA-5fhc-4v76-7q52 (medium), published 2026-12-22, turned the daily vulnerability watch red from 2026-12-23. It is fixed in `wcmatch` 13.0, which Semgrep 1.190.0, the latest, still does not allow (`wcmatch~=8.3`). Recorded as an exception in `tools/semgrep/osv-scanner.toml`, expiring on 2027-03-16 like the others. The slow match needs a path pattern with three or more `**`; the patterns Semgrep builds from this project's rules have at most two. Measured with `wcmatch` 8.5.2 on crafted 4 KB paths: at most 0.3 ms per match, against 1 s for the advisory's own pattern on a 1 KB path. A rule path with its own `**` needs this looked at again.

Dependabot raises them again if a fix arrives through Semgrep or GoReleaser; review them then.

## Go 1.27 (2026-12-24, replaces Dependabot #93)

**Owner decision (2026-12-24): move to Go 1.27 now**, on the condition that every module and dependency keeps working. It replaces the decision of 2026-12-22 to stay on 1.26. Both reasons recorded then are gone: Go 1.27.5 has the fixes that 1.27.4 lacked, with an official image, and golangci-lint is built from source by the same Go as the rest, so moving every module together keeps it working. gremlins 0.7 and later need Go 1.27.

- **Moved together**: all six Go modules (`go.mod` and those under `tools/`) and the Dockerfile's build image are on 1.27.5. CI reads its Go version from `go.mod`, so no workflow file changed. No module has a `toolchain` line; the `go` line pins the patch version, as before.
- **golangci-lint** stays at v2.16.0, the latest release, now built with Go 1.27.5.
- **gremlins 0.7.0**, as #93 proposed. 0.6.0 ignored `--threshold-efficacy` on the command line; 0.7.0 applies it, so the 80% floor in `scripts/ci/mutation.sh` is now enforced.
- **Changed behaviour found and contained**: Go 1.27's `crypto/x509` names ML-DSA keys, which 1.26 left unknown. The collector's parser boundary refuses names it does not know, so one ML-DSA certificate would have made its whole file unreadable. Such certificates are still reported with an unknown key algorithm, as on 1.26. Tests written first and seen failing. Reporting ML-DSA by name is a feature of its own, and is not done.
- **Dependabot** no longer skips newer gremlins releases. It still skips Go minor versions of the build image, because a minor version moves every module and image together.

## Console redesign, pull request A: design system and app shell (2026-12-25)

**Owner decisions (2026-12-22 and 2026-12-25)**: the standard in [docs/design](design/README.md); two feature-sized pull requests, this one and one that moves every page; Stylelint outside `web/`; a built-in component gallery; the license allowlist unchanged. A pull request now covers a whole feature or a related group of fixes (CONTRIBUTING.md, AGENTS.md and the template say so).

- **Tokens** (`web/src/ui/tokens`): every colour, size and space, in light and dark, generated from `tokens.json`. Tests hold each listed colour pair to WCAG 2.2 AA in both themes.
- **Fonts and icons**: Inter 4.1, JetBrains Mono 2.304 (Latin subsets) and 30 Lucide 1.96.0 icons, served by the console itself. No runtime dependency was added.
- **Components and layout** (`web/src/ui`), each with a test, a gallery entry and a README. A rating is outlined and names its source; a priority is filled and has a level icon, so the two no longer look alike.
- **App shell**: a side menu in four groups and a user menu replace the top bar. Routes, role rules, deep links and sign-in are unchanged. **Pages keep their content and layout**; they move in pull request B.
- **Lint**: pages may not use raw elements or raw values. Files from before the standard are in two baselines that a check only lets shrink.
- **Third-party notices**: `THIRD_PARTY_NOTICES.txt` is generated, checked in CI, shipped in the server image and shown under Licences in the user menu. **Consequence**: an update of a shipped Go module, npm package or base image, Dependabot's included, fails CI until `make notices` is run and committed. **Assumption**: the console bundles the file rather than linking to it, because the server serves no `.txt` file and changing that is outside this pull request.
- **Open**: the released collector archive does not carry the notices file; only the server image was asked for.

## Operator request limits (2026-12-27)

The browser tests of the console redesign failed now and then: `GET /auth/session` answered 429. The address budget (100 at once, then 20 a second) counted every script, style and font, so one first page load spent 8 to 13 of it. In 10 local runs of the dark project, 6 failed this way.

**Owner decision (2026-12-27)**: the address check stays first, before any session lookup or token verification; the console's own files stop counting; the address budget goes up; the budget per user (50 at once, then 10 a second) stays.

- **Files**: `GET` and `HEAD` of the page and of anything under `/assets/` spend no budget. They need no sign-in and no database.
- **Address budget**: 500 at once, then 100 a second, which is ten users' budgets. Without files, opening Home costs 7 requests, so about 70 people behind one address can open it at the same moment.
- **What it admits**: one address can now cause up to 100 session lookups or sign-in starts a second, against 20 before. A laptop with an in-memory database did about 11,000 of either a second. A sign-in start stores a row that expires after 10 minutes.
- **Still true**: people behind one address share its budget, so enough traffic from one of them, signed in or not, can lock the others out. Avoiding that means looking up the session before the address check, which would let made-up cookies reach the database.

## Simplicity cuts S1, S2, S3, S5 and S6 (#106, 2026-12-26)

**Owner decision (2026-12-14)**: the simplicity list in [Decisions](DECISIONS.md#simplicity-2026-12-14). #106 had no entry here; this is it, written from its diff.

- **S1**: `quantumradar setup` generates the collector CA unless the operator brings one: a root for 10 years and an issuer for 5 (`internal/identity/ca.go`). `server init` uses the same lifetimes.
- **S2**: the server runs one worker inside it by default (`internal/worker`); `-worker=false` turns it off, and `cmd/worker` stays for larger installs.
- **S3**: the analyst role is gone from the server. Migration 0013 deletes analyst sessions and allows only viewer, operator and administrator; a token with the old role gets no role.
- **S5**: the README is one page for adopters; build and operating notes moved to `docs/DEVELOPMENT.md` and `docs/OPERATING.md`.
- **S6**: the OpenAPI file lists only served routes, and `internal/httpapi/openapi_test.go` fails on a route that is not.

## Clean-up: the last cuts, the release plan and the working rules (2026-12-28)

- **Pull request titles**: Dependabot's own titles may pass 100 characters; the form is still checked. The author comes from the pull request event, never from the title. `scripts/ci/pr-title-test.sh` runs in stage 1 and checks both cases.
- **Go comments**: comments no longer say a tool needs a newer Go. Every module has been on Go 1.27.5 since #100.
- **S4**: `server doctor` and `collector managed-scan` are removed, with no shims; `quantumradar doctor` and `collector managed-run` do the same work. Their tests moved with every check kept. The browser test of collector health makes its waiting scans with `source-upload`, of a repository the collector is also assigned, because `managed-run` needs the server's plans before it scans (owner decision, 2026-12-28).
- **Changed behaviour (owner decision, 2026-12-28)**: once delivering the backlog finds the server unavailable, `managed-run` does not ask for plans as well. It reports the outage once, sends its quiet heartbeat and keeps the backlog.
- **S3, the console's part**: the console's role list, labels and tests no longer know the analyst role. The migrations and the server tests that refuse the role keep it.
- **Guides**: the owner's draft adds [Decisions](DECISIONS.md) and the [release plan](RELEASE_PLAN.md), rewrites `AGENTS.md`, adds a root `CLAUDE.md` that loads it, and removes `CODEX_START.md`. CONTRIBUTING, Development, the baseline, the pull request template and the Makefile's first comment now match what CI does.

## Console redesign, pull request B: every page (2026-12-28)

**Owner decisions**: the design standard, the order of the pages and the wording table (2026-12-25), and four read-only server additions (2026-12-28).

- **Server, no migration**: `GET /v1/findings` filters by headline `rating`; each asset in `GET /v1/assets` counts its current findings by priority; `GET /v1/findings/summary` counts the hosts with a finding rated broken, disallowed or deprecated, out of all hosts, and names the rules release in use. Roles and limits are those of the routes they extend. Tests in `internal/inventory/console_reads_test.go`, each seen failing without its change.
- **Findings**: rating and priority filter together, each filter is a removable chip, and the address holds them. The drawer opens with the risk and what to do, then why this priority, why this rating, exposure and evidence, with IDs in the technical details.
- **Home**: the setup steps until a first scan reports; then "Fix next" with the five highest-priority findings and why, leaving out those that are Low because they are not quantum-vulnerable (it reads at most 500 Low findings and says so when there are more), counts by priority and rating, coverage, collector health and the rules in use.
- **Fleet, Collectors, Scans, Coverage and System health** use the same tables, badges and drawers. A partial or failed scan says why in words.
- **Onboarding**: the Add a host wizard has a sixth step that waits for the first scan and shows what it found.
- **Wording**: every term in [wording.md](design/wording.md) is replaced. Host details nobody set read "Assumed: faces the internet, data secret 2 years".
- **Lint**: both baselines are empty and `web/src/styles.css` is removed.
- **Assumptions shown on screen**: where a stored assessment holds a host value equal to the default and does not name it as assumed, the drawer says it was "set by an operator, or assumed if nobody has", because the data cannot tell the two apart.
- **Limit of the Last scan column**: Fleet reads the 100 newest scans once. A host outside them links to its own scans instead of being called unscanned.
- **Known and left alone**: a Semgrep message in `tools/semgrep/rules/console.yml` still names `styles.css`; that folder is in an open Dependabot pull request.

## Request limit per user, and refused reads (2026-12-28)

The browser test "the keyboard reaches the skip button, every section and the user menu" failed in CI on #111: after a reload, Home's heading did not appear.

**What was measured**: ten local runs of the dark project all passed, but the limit per user (50 at once, then 10 a second) refused 160 reads in them, every one with 429. The limit per address refused none. In 4 of the 10, reads of that very test were refused. **What was not**: `/auth/session` was never the one refused, so CI's failure was not reproduced. **Assumption**: in CI it was. The console then shows only an error, with no heading, until someone presses "Try again".

**Owner decision (2026-12-28)**: raise the limit per user and let the console try again.

- **Limit per user**: 200 requests at once, then 20 a second. The limit per address is unchanged (500 at once, then 100 a second) and still comes first. It is no longer ten users' budgets: two people behind one address can spend theirs in full at the same moment, and a third cannot.
- **Refused reads**: the console waits as long as `Retry-After` says, at most 5 seconds, then reads again, at most twice. Without a wait it can read, it waits 1 second. The page shows that it is loading meanwhile; after the last try it shows the error and "Try again", as before.
- **Never repeated**: a write, any other refusal, and a read whose page has been left.
- **Checked**: the full browser suite passed ten times out of ten (71 of 71 each, light and dark), as five runs in a row on each of two fresh quickstarts side by side.

## Tester fixes, wider default scan and an honest scan note (2026-12-30)

**Owner decisions**: the eight lines dated 2026-12-30 in [Decisions](DECISIONS.md).

- **Installed collector**: every scan by the installed service failed. Cause, reproduced on systemd 255: `RestrictSUIDSGID=yes` makes systemd refuse `openat2`, which the scanner opens every folder with, because a filter cannot see the mode behind its pointer. With the line the first scan failed with 0 observations; without it the same scan was partial with 113.
  - **Given up**: systemd no longer stops the service from creating set-user-ID or set-group-ID files.
  - **Still in place**: `NoNewPrivileges`, an account without privileges, no capabilities unless `--read-all`, and only the state folder writable, so such a file could only belong to that account and sit in its private folder.
  - The installer's check now opens folders as the scanner does, under the unit's own settings, and says `FAIL` where it only warned. A failed scan names the folder in the journal and on its page.
- **Certificates**: a file with several certificates gave one finding, because all shared the file's locator. The first keeps it, so existing findings keep their identity; later ones add their position. Reordering a bundle therefore shows as changes. On an Ubuntu 24.04 host the system root bundle holds 112 certificates, so it now gives 112 findings where it gave one.
- **Quickstart sign-in**: Keycloak's data is on the volume `qr-keycloak`.
- **Scan note**: recorded by the collector, stored in `scan.note` (migration 0014), returned by the scans API and shown on the scan's page. It holds folder names, file types, reasons and counts, never a path. The server refuses a complete scan whose note says something was skipped, or leaves out a folder or detector of the scope. A collector from before the note still works; a server from before it refuses the note, so upgrade the server first.
- **File picking** moved to one list, `internal/discovery/host/filetypes_linux.go`, which the note shows. A file no chosen detector reads is no longer opened. A name such as `ld.so.conf` no longer counts as an unreadable program: only a file that starts as an ELF file does.
- **Default folders**: twelve, with those missing on a host left out. A default folder that is a link into another selected one is read there. One that links elsewhere cannot be opened, so the check fails and names it.
- **Schedule**: a partial full scan now counts. Tests cover a fixed interval, a daily time, an older scope and Scan now, each seen failing first. A scan cut off by a stop of the service or a restart of the host is no longer kept: `scanToSpool` drops it when the run's own context has ended, so it cannot make the scope wait with only part of its files read, and the next run scans again. A scan that reaches its own 5-minute limit ends by a separate deadline and is still kept as partial and counts. Both cases have a test; the stop test was seen failing first (the cut-off scan was kept as partial).
- **Images**: the scanner image holds `LICENSE` and `THIRD_PARTY_NOTICES.txt`; `node:22-trixie-slim` and `debian:trixie-slim` are at the digests of #107.

**Measured** on arm64 containers on a developer's machine, not on a customer's host:

| What | Result |
| --- | --- |
| Synthetic benchmark, 10,000 files, pinned to one CPU, 2 CPU and 4 GiB cgroup, 3 runs | 0.07 s, at most 0.06 CPU seconds, memory bound 51,264 KiB |
| Synthetic benchmark, 200,000 entries, same limits, 3 runs | 0.37 to 0.45 s, 0.36 to 0.44 CPU seconds, memory bound 51,576 KiB |
| First default scan of the installed service, Ubuntu 24.04 with few packages | 1.4 s for the whole service run, Partial: 114 certificates, 42 programs or libraries, 5 packages |

These files were in the page cache or empty, so a real disk will be slower. **Before the release**, a scan still has to be tried on a real host with 2 vCPUs and 4 GiB.

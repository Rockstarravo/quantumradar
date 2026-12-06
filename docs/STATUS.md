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

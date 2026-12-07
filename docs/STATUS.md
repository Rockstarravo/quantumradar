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
- The scanner image needs Python 3 and a JDK at runtime for the AST helpers. The Compose reference image bundles both.
- M3 inventory and fleet work depends on the open identity decisions: the IdP and private CA (ADR 003). No M3 code has been started.

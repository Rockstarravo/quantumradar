# Contributing

Every pull request runs the CI workflow, once. Pushes to `main` run it again after merging. Each check has a local command that does the same thing. `make ci` runs them all, except the container image builds and the arm64 runner.

Tests that need PostgreSQL run when `QR_TEST_DATABASE_URL` names a PostgreSQL 16 server whose role may create databases; without it they skip. CI sets `QR_REQUIRE_DATABASE=1`, so a missing database fails there instead of skipping.

## Pipeline

```mermaid
flowchart LR
  PR[Pull request or push to main] --> S1[1 · Checks]
  PR --> S2[2 · Test]
  PR --> S3[3 · Security]
  PR --> S5[5 · Build]
  PR --> S6[6 · End to end]
  S1 --> ALL[✅ All required checks]
  S2 --> ALL
  S3 --> ALL
  S5 --> ALL
  S6 --> ALL
  CRON[Every day] --> W[Daily vulnerability watch] --> ISSUE[Opens or updates one issue]
```

The stages run in parallel. Stage numbers leave room for stages still to come (4, code quality; 7, nightly; 8, release; a version tag runs `release.yml`). Branch protection needs only **✅ All required checks**, which passes when every stage passed. Renaming or adding a job therefore never blocks merging.

## Checks

| Check | What it does | Why | Locally |
| --- | --- | --- | --- |
| 1 · Lint · Go | `gofmt`, `go mod tidy -diff` and `go mod verify` (also for `tools/`), `go vet`, `staticcheck -checks all` | Consistent code; catches bugs and style problems before review | `make lint` |
| 1 · Lint · Workflows and scripts | `actionlint` on every workflow (with shellcheck on each `run:` step), `shellcheck` on `scripts/` and `deploy/` | Broken or unsafe workflow and shell code | `make lint` |
| 2 · Test · Go (amd64), (arm64) | The whole Go test suite with the race detector, shuffled, three times, against PostgreSQL 16 and JDK 21, on native runners | Correctness on both supported architectures; the collector's seccomp sandbox differs per architecture | `make test` |
| 2 · Test · Coverage floor | Statement coverage across all packages against `.github/coverage-floor` | Coverage may only rise; raise the floor when it does | `make cover` |
| 2 · Test · Collector resource profile (arm64) | Scans a benchmark tree under a 2-CPU, 4 GiB cgroup | The collector's resource budget on a small host | see `testdata/host/resource_benchmark.py` |
| 2 · Test · Console | `npm ci --ignore-scripts`, typecheck, Vitest, production build, and a check that the build has no inline script, style or `data:` URL | The console must run under its content security policy | `make web` |
| 3 · Security · Go vulnerabilities | `govulncheck`: vulnerabilities this code can reach | Reachable vulnerabilities are fixed first | `make security` |
| 3 · Security · Dependency vulnerabilities and licenses | OSV-Scanner over `go.mod` and `web/package-lock.json`, failing on any known vulnerability and on a license outside MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause and ISC; `go-licenses` checks the same allowlist | Shipped dependencies stay patched and license-compatible with MIT | `make security` |
| 3 · Security · Secrets and configuration | Trivy over the repository: misconfigurations in Dockerfiles and Compose files, committed secrets | No credentials in git; safe container settings | `docker run --rm -v "$PWD:/src:ro" aquasec/trivy:0.77.0 fs --scanners misconfig,secret /src` |
| 5 · Build · Binaries | `server`, `worker`, `collector` and `scanner` for linux amd64 and arm64, trimmed, with checksums in the job summary | Every commit can be released | `make build` |
| 5 · Build · Scanner image | Builds the scanner image from digest-pinned bases, runs the Compose acceptance fixture, Trivy-scans the image (fails on a fixable HIGH or CRITICAL) | The offline scanner works and its image has no fixable serious vulnerability | `docker compose --profile source build scanner` |
| 6 · End to end · Quickstart | `docker compose up` from a clean checkout; signs in as the first administrator through Keycloak, verifying TLS, and reads the demo findings; checks a second start changes nothing; installs the collector on the runner with `deploy/collector/install.sh` under systemd and checks its first scan arrives; Trivy-scans the server image | The one-command setup, sign-in and collector install keep working | `docker compose up -d && docker compose logs -f seed` |
| ✅ All required checks | Passes when every job above passed | The single required check for branch protection | — |

**Daily vulnerability watch** runs stage 3 and the image scans on `main` every day, plus OSV-Scanner over the pinned tools. Advisories are published without any code change, so this watch never turns `main` red. A failure opens an issue labelled `vulnerability-watch`, or comments on the open one. A clean run closes it.

## Tools

Tools are pinned in `tools/go.mod` (and `tools/osv/go.mod` for OSV-Scanner, which needs a newer Go), checksummed in their `go.sum`, and built into `.bin/` by `make tools`. Nothing is installed with `@latest`. To update a tool, run `go get -tool <module>@<version>` in that directory and commit `go.mod` and `go.sum`.

## Workflows

- Every workflow sets `permissions: {}` at the top and grants each job only what it needs.
- Actions are pinned by full commit SHA, and container images by digest.
- Every job has a timeout. A new push to a pull request cancels its older run.

## Adding a dependency

Any new Go module or npm package must pass the license allowlist and have no known vulnerability. If a dependency cannot meet that, record the decision in `docs/STATUS.md` before adding it.

# Contributing

Every pull request runs the CI workflow, once. Pushes to `main` run it again after merging. Each check has a local command that does the same thing. `make ci` runs most of them. It leaves out what needs Docker, a browser, an arm64 runner or a pull request: the image builds and Trivy scans, the end-to-end stage, the arm64 tests, the collector's resource profile and the title check. It also leaves out the SBOM (`make sbom`).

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

The stages run in parallel. Stage numbers 4, 7 and 8 are not used. A stable or candidate tag runs `release.yml`, described in [Development](docs/DEVELOPMENT.md#releases). Branch protection needs only **✅ All required checks**, which passes when every stage passed. Renaming or adding a job therefore never blocks merging.

## Checks

| Check | What it does | Why | Locally |
| --- | --- | --- | --- |
| 1 · Lint · Go | `gofmt`, `go mod tidy -diff` and `go mod verify` (also for each module under `tools/`), `go vet`, `staticcheck -checks all`, and `golangci-lint` with the linters in `.golangci.yml` (gosec, errcheck, errorlint, bodyclose, noctx, sqlclosecheck and more) | Consistent code; catches bugs, unchecked errors, leaks and security mistakes before review | `make lint` |
| 1 · Lint · Console | `oxlint` (correctness, suspicious code, React hooks, accessibility, components instead of raw elements; see `web/.oxlintrc.json`), Stylelint (design tokens only; see `tools/ui-lint`), generated tokens and icons are current, and Prettier | Console bugs, inconsistent formatting, and pages that drift from the [design standard](docs/design/README.md) | `make web-lint` |
| 1 · Lint · Secrets in history | `gitleaks` over the whole git history, with findings redacted in the log | A credential committed and then removed is still in git | `make lint` |
| 1 · Lint · Workflows, scripts and Dockerfile | `actionlint` on every workflow (with shellcheck on each `run:` step), `zizmor` (workflow security: injection, permissions, pinning, credential persistence), `shellcheck` on `scripts/` and `deploy/`, release order and version tests, pinned tool scan selection tests, `hadolint` on the Dockerfile | Broken or unsafe workflow, shell and image code | `make lint` |
| 1 · Lint · Pull request title | The title follows Conventional Commits, `type(scope): summary`, at most 100 characters (Dependabot's own titles may be longer); read from the pull request when the job runs, so a re-run checks a renamed title | The title becomes the merge commit's description | `scripts/ci/pr-title.sh "feat(console): …"` |
| 2 · Test · Go (amd64), (arm64) | The whole Go test suite with the race detector, shuffled, three times, against PostgreSQL 16 and JDK 21, on native runners | Correctness on both supported architectures; the collector's seccomp sandbox differs per architecture | `make test` |
| 2 · Test · Coverage floor | Statement coverage of shipped Go code: in total at least `.github/coverage-floor`, each package at least 85%, `internal/knowledge` and `internal/assessment` at least 95%, and changed lines at least 90% (`scripts/ci/coverage-gate.sh`) | Coverage may only rise; raise the floor when it does | `make cover` |
| 2 · Test · Collector resource profile (arm64) | Scans two synthetic trees, of 10,000 files and of 200,000 entries, under a 2-CPU, 4 GiB cgroup | The collector's resource budget on a small host | see `testdata/host/resource_benchmark.py` |
| 2 · Test · Fuzz | Every fuzz target for 20 seconds | Malformed input is refused, never a crash | `make fuzz` |
| 2 · Test · Console | `npm ci --ignore-scripts`, typecheck, Vitest with at least 90% coverage of statements, branches, functions and lines, production build, and a check that the build has no inline script, style or `data:` URL | The console must run under its content security policy | `make web` |
| 3 · Security · Go vulnerabilities | `govulncheck`: vulnerabilities this code can reach | Reachable vulnerabilities are fixed first | `make security` |
| 3 · Security · Dependency vulnerabilities and licenses | OSV-Scanner over `go.mod` and `web/package-lock.json`, failing on any known vulnerability and on a license outside MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause and ISC; `go-licenses` checks the same allowlist; `THIRD_PARTY_NOTICES.txt` must be current (`make notices`) | Shipped dependencies stay patched and license-compatible with MIT | `make security` |
| 3 · Security · Secrets and configuration | Trivy over the repository: misconfigurations in Dockerfiles and Compose files, committed secrets | No credentials in git; safe container settings | `docker run --rm -v "$PWD:/src:ro" aquasec/trivy:0.77.0 fs --scanners misconfig,secret /src` |
| 3 · Security · Semgrep (project rules) | The project's own rules in `tools/semgrep/rules`, tested on their examples first, then run over the repository | Catches project-specific mistakes the general linters miss | `make security` |
| 3 · Security · Software bill of materials | Builds the CycloneDX SBOM of the Go modules and the console's packages | The release's SBOM keeps working | `make sbom` |
| 5 · Build · Binaries (linux amd64 and arm64, reproducible) | GoReleaser builds `server`, `worker`, `quantumradar` and `collector` exactly as a release does (unsigned); a check that the files are exactly what a release publishes, all binaries static executables for the right machine and all eleven payload files including the installer, LICENSE and THIRD_PARTY_NOTICES.txt in `SHA256SUMS`; a second build in another folder with its own Go cache must match byte for byte | Every commit can be released, and anyone can rebuild a release and get the same bytes | `make build reproducible` |
| 5 · Build · Scanner image | Builds the scanner image from digest-pinned bases, runs the Compose acceptance fixture, checks nothing from the tests or tools (`e2e/`, `tools/`, `node_modules`, Playwright, axe, Semgrep, sources) is inside and that `LICENSE` and `THIRD_PARTY_NOTICES.txt` are, the same as in the repository, Trivy-scans the image (fails on a fixable HIGH or CRITICAL) | The offline scanner works, ships nothing it should not, and has no fixable serious vulnerability | `docker compose --profile source build scanner && scripts/ci/image-contents.sh quantumradar-scanner:local` |
| 6 · End to end · Quickstart | `docker compose up` from a clean checkout; signs in as the first administrator through Keycloak, verifying TLS; adds the preflight test host and reads its findings; runs the browser tests in `e2e/`, with axe and a check for CSP violations; checks a second start changes nothing; installs the collector on the runner with `deploy/collector/install.sh` under systemd and checks its first scan arrives, then its check, upgrade and uninstall; checks nothing from the tests or tools is in the server image and Trivy-scans it | The one-command setup, sign-in and collector install keep working | `docker compose --profile preflight-check up -d && docker compose logs welcome`, then the browser tests as in `e2e/README.md` |
| 6 · End to end · Load smoke | One minute of load from 10 collectors | Ingest and projection keep up | `make load-smoke` |
| ✅ All required checks | Passes when every job above passed | The single required check for branch protection | — |

The stage 3 dependency job scans **pinned tools on pull requests**. `scripts/ci/osv.sh --tools-if-changed origin/main HEAD` scans for vulnerabilities when the PR changes any input listed in that script or the script itself. Other changes skip the tools scan. Use `scripts/ci/osv.sh --tools` for an unconditional scan. Stage 1 checks selection with `scripts/ci/osv-tools-test.sh` and the release workflow with `scripts/ci/release-test.sh`.

**Daily vulnerability watch** runs stage 3 and the image scans on `main` every day, plus OSV-Scanner over the pinned tools. Advisories are published without any code change, so this watch never turns `main` red. A failure opens an issue labelled `vulnerability-watch`, or comments on the open one. A clean run closes it.

**Beside CI:**
- **CodeQL** (`codeql.yml`) analyses Go, JavaScript and TypeScript on pull requests, on `main` and weekly. Findings appear under Security → Code scanning.
- **OpenSSF Scorecard** (`scorecard.yml`) rates the repository's supply-chain practices weekly, on `main` and when branch protection changes. It feeds the README badge and code scanning.
- **PR summary** (`pr-summary.yml`) posts one comment on each pull request after CI, and updates it after each later run. It lists every check with its result and time, plus the coverage. It runs from the default branch and treats the pull request's results as data, so it also works for forks.
- **Dependabot** (`.github/dependabot.yml`) opens one grouped pull request a week per ecosystem: Go modules (the root and each tool module), npm (the console, the browser tests and Stylelint), pip (Semgrep and zizmor), actions, and Docker and Compose images. Each update waits until its release is a week old; security updates come at once. Titles look like `build(deps): ...`.
- **Release** (`release.yml`) runs on `vX.Y.Z` and `vX.Y.Z-rc.N` tags. [Development](docs/DEVELOPMENT.md#releases) says what it publishes and how to verify it.

## Tools

Go tools are pinned in `tools/go.mod`, checksummed in its `go.sum`, and built into `.bin/` by `make tools`. Four have modules of their own, so their dependencies never move the others': `tools/osv` (OSV-Scanner), `tools/lint` (golangci-lint), `tools/gitleaks` and `tools/goreleaser`. To update a Go tool, run `go get -tool <module>@<version>` in its directory and commit `go.mod` and `go.sum`.

Other tools are pinned the same way:

- zizmor: by version and wheel hash in `tools/zizmor/requirements.txt`. `scripts/ci/zizmor.sh` installs it into `.bin/` with `--require-hashes`.
- hadolint: as an image pinned by digest in `scripts/ci/hadolint.sh`.
- oxlint and Prettier: as exact versions in `web/package.json` and the lockfile.
- Stylelint: in `tools/ui-lint`, with its own lockfile. Its packages use licenses the console's allowlist refuses, and nothing in it ships.

Nothing is installed with `@latest`.

### Pre-commit hooks (optional)

`.pre-commit-config.yaml` runs the fast stage 1 checks on each commit: gitleaks on the staged changes, gofmt, golangci-lint on what changed, oxlint, Prettier, actionlint, zizmor and shellcheck. Every hook is local and uses the pinned tools above. After `make tools` and `(cd web && npm ci --ignore-scripts)`, run `pre-commit install`. CI runs the full checks either way.

### Lint exceptions

A finding is fixed, or suppressed where it occurs with `//nolint:<linter> // reason` (`// oxlint-disable-next-line <rule>` in the console). golangci-lint refuses a suppression without a named linter and a reason. Rules turned off for the whole repository are listed, each with its reason, in `.golangci.yml`, `web/.oxlintrc.json`, `.github/zizmor.yml` and `.hadolint.yaml`.

## Workflows

- Every workflow sets `permissions: {}` at the top and grants each job only what it needs.
- Actions are pinned by full commit SHA, and container images by digest.
- Every job has a timeout. A new push to a pull request cancels its older run.

## Adding a dependency

Any new Go module or npm package must pass the license allowlist and have no known vulnerability. If a dependency cannot meet that, record the decision in `docs/STATUS.md` before adding it.

## Changing the console

The look, the wording and how they are built are one standard: [docs/design](docs/design/README.md). In short:

- Pages compose the components and layout primitives in `web/src/ui`; colours, sizes and spaces come from tokens. The lint enforces both. Its two baselines of exceptions are empty, and stay empty.
- `npm run gallery` in `web/` shows every component in light and dark. A new component gets its code, stylesheet, test, gallery entry and README.
- After changing `tokens.json` or an icon, run `npm run tokens` or `npm run icons`.
- After changing a shipped dependency, a font, an icon or a base image, Dependabot's updates included, run `make notices` and commit the result.
- A new component or token starts with an issue from the "UI change" template. Show before and after screenshots in the pull request.

## Pull requests

- A pull request covers a whole feature or a related group of fixes. Split it only when a part needs separate testing or review. Run the checks locally and push when it is ready, so CI runs once. The template asks what changed, why, and how it was verified.
- Titles follow Conventional Commits: `feat`, `fix`, `docs`, `ci`, `build`, `chore`, `refactor`, `perf`, `test`, `revert`, `style`, `deps` or `security`, an optional lowercase scope, and `!` for a breaking change.
- `.github/CODEOWNERS` requests the maintainer's review on every change. CI, supply-chain and security-sensitive paths are listed separately.

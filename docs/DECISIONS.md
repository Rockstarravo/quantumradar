# Decisions

The owner's decisions, and whether the code on `main` follows them. Checked against `main` at 2cac9b3 (2026-12-28), plus the pull request that added this page.

- `[x]` the code on `main` shows it. The line names the file or pull request.
- `[ ]` it is not on `main`, or only partly. The line says what is missing.

An open line is not a go-ahead to build it. What goes into v0.1.0 is in the [release plan](RELEASE_PLAN.md). How each piece was built and tested is in [Status](STATUS.md). The quote behind each rating is in [Rule sources](RULE_SOURCES.md).

## Product

- [x] **Results are deterministic and rest on evidence; anything assumed says so** (2026-12-15). `internal/assessment` is a pure function, and the console marks assumed facts.
- [x] **Phones are out of scope** (2026-12-13). The phone browser tests were removed in #79.
- [x] **Collector certificates come from a built-in issuer, and operators sign in through Keycloak** (2026-12-07). `internal/identity`, `internal/oidc`. Since S1 below, setup makes the issuer's CA unless the operator brings one.
- [x] **Locations are keyed identifiers, so no path is exposed** (2026-12-07). `Locator` in `internal/contracts/wire.go`. The next line changes this for findings, in v0.2.
- [ ] **Findings show the file's full path, with a setting for the relative one** (2026-12-27). Changes the decision above. Moved to v0.2. Not on `main`: findings show only a line number. Who sees the paths is not settled.
- [x] **`setup` and `doctor` live in a `quantumradar` command, and production runs on Docker Compose** (2026-12-12). #53.
- [x] **Hosts have selectable scan intervals, weekly included, and Scan now** (2026-12-16). #67, #79.
- [x] **The quickstart is a real install with no demo data; a test host is opt-in** (2026-12-22). #91.
- [x] **The console is redesigned in two pull requests** (2026-12-25): the design system and app shell (#105), then every page ("Console redesign, pull request B" in [Status](STATUS.md)). Both lint baselines are empty and `web/src/styles.css` is gone.
- [x] **The request limit per address stays the first check, ignores the console's own files and is higher** (2026-12-27). #105.
- [x] **The request limit per user is 200 at once, then 20 a second, and the console tries a refused read again by itself** (2026-12-28). Replaces "the limit per user is unchanged" (2026-12-27). `internal/httpapi/limits.go`, `web/src/api.ts`, #111.

- [x] **A new host starts with the usual crypto places and all five detectors, with /etc alone as a choice** (2026-12-30). `usualFolders` in `web/src/hostScope.ts`, `usual_folders` in `deploy/collector/install.sh`. The list itself is a proposal for the owner's review. The quickstart's test host stays on `/etc`.
- [x] **One scan reads up to 200,000 entries in each folder; the 5-minute stop stays** (2026-12-30). Replaces 10,000. `maxFolderEntries` in `cmd/collector/agent_linux.go`.
- [x] **Every host scan says what it covered and what it skipped** (2026-12-30). `internal/contracts/note.go`, migration 0014, `web/src/views/ScanNote.tsx`.
- [x] **Only the standard file types are read; other names are counted, not opened up** (2026-12-30). `internal/discovery/host/filetypes_linux.go`.
- [x] **Advice to move to something else ends with "Before you remove this, check which clients still use it."** (2026-12-30). `web/src/priority.ts`.
- [x] **A partial scan waits for its normal schedule, as a complete one does** (2026-12-30). Replaces "partial and failed scans do not postpone a due scan". It still never confirms a removal. A scan cut off by a stop of the service or a restart is not kept, so it never counts. `internal/inventory/plans.go`.
- [x] **The installed collector's service runs without `RestrictSUIDSGID`; every other protection stays** (2026-12-30). `deploy/collector/install.sh`; what that gives up is in [Status](STATUS.md).
- [x] **The scanner image carries the license files** (2026-12-30). `Dockerfile`, `scripts/ci/image-contents.sh`. The same pull request takes over the base images of #107.

## Ranking

- [x] **Tiers, never a score** (D1, 2026-12-13): High, Medium, Low, Unknown, with a fixed order inside a tier. `internal/assessment`.
- [x] **A host nobody has described faces the internet and holds data that stays secret for 2 years** (D2, 2026-12-13). `internal/assessment/context.go`. The High line for key exchange is 5 years.
- [x] **Deadlines are shown and never change a priority** (2026-12-14). `internal/assessment/deadlines.go`.
- [x] **Sensitivity is recorded but does not affect ranking yet** (2026-12-14). #78.

## Rules and sources

- [x] **Rules ship inside the binaries** (D3, 2026-12-13). `internal/knowledge/baseline.go`. A separate rules repository comes later.
- [x] **Four sources: NIST, IETF, BSI TR-02102-1 and UK NCSC** (2026-12-16). Replaces "NIST only" (2026-12-14). #83, #85, #90.
- [x] **Each source rates on its own, and the strictest sets the headline** (2026-12-16). #83, #84.
- [x] **Every rating carries its source's exact words, and RULE_SOURCES.md is generated from them** (2026-12-16). `internal/knowledge/baseline.json`.
- [x] **A draft never decides a rating** (2026-12-16). It may add a dated note, as for SHA-224.
- [x] **The owner reviews every change to the rules and the expected answers** (2026-12-16). `.github/CODEOWNERS`. Whether GitHub enforces it is a repository setting this check could not see.
- [x] **AES-128 and AES-192 carry no "prefer AES-256" advice without a source** (2026-12-16). Dropped in #83.
- [x] **AES with no known size stays resistant, with the key size marked missing** (2026-12-16). Rule `aes-size-unknown`.
- [x] **3DES is never called "broken"** (2026-12-14). It was to stay "deprecated". Since the four-source rules, NIST's words make 3DES encryption "disallowed" (#83).
- [x] **Key-establishment advice names ML-KEM and the ML-KEM-768+X25519 hybrid, for now** (2026-12-16). The final call is issue #81.

## Fix-first list (2026-12-14)

- [x] **F1. Fuzz failure on `main`.** #75.
- [x] **F2. Daily vulnerability watch passes again.** #75. A new advisory turned it red on 2026-12-23, answered in #101.
- [x] **F3. A call's purpose reaches the advice.** #76.
- [x] **F4. One purpose table, and never an empty advice panel.** #76.
- [x] **F5. AES key sizes are kept, and impossible sizes are Unknown.** #76.
- [x] **F6. A TLS version alone never reads as quantum safe.** #76.
- [x] **F7. The host details form refuses a stale save and shows both versions.** #78.
- [x] **F8. Reviewed expected answers run in required CI.** #80, `internal/golden/manifest.json`.

## Simplicity (2026-12-14)

- [x] **S1. Setup generates the collector CA by default; bringing your own is an option.** #106, `cmd/quantumradar/setup.go`. The root lasts 10 years and the issuer 5.
- [x] **S2. The server runs one worker inside it by default; `cmd/worker` stays for larger installs.** #106, `internal/worker`. `-worker=false` turns it off.
- [x] **S3. The analyst role is cut.** #106, `internal/oidc/verifier.go` and migration 0013. The console's leftovers went in the pull request that added this page.
- [x] **S4. `server doctor` and `collector managed-scan` are cut.** In the pull request that added this page. `quantumradar doctor` and `collector managed-run` stay.
- [x] **S5. The README is one page for adopters, and build notes move to `docs/`.** #106: 45 lines, with the rest in `docs/OPERATING.md` and `docs/DEVELOPMENT.md`.
- [x] **S6. The OpenAPI file lists only routes that exist.** #106. `internal/httpapi/openapi_test.go` fails on any other route.
- [x] **S7. No history until the rules repository exists; the rules version shows in `quantumradar rules` and System health.** `web/src/views/HealthView.tsx`, in the redesign's second pull request. Home shows it too.
- [x] **S8. No new risk page; priority shows on Findings and in a Home card.** Findings has the column, filter, sort and "Why this priority", and Fleet has the host details form. `web/src/views/HomeView.tsx` has the Home card, in the redesign's second pull request.

## Tests, CI and dependencies

- [x] **Coverage is at least 90%, for Go and for the console** (2026-12-13). `.github/coverage-floor`, `web/vite.config.ts`.
- [x] **Only open-source tools, run in GitHub Actions; no SonarQube Cloud or Codecov** (2026-12-13).
- [x] **OSV-Scanner alone, without GitHub's dependency review** (2026-12-12). `scripts/ci/osv.sh`.
- [x] **axe (MPL-2.0) is allowed in tests and never ships** (2026-12-12). `e2e/package.json`, `scripts/ci/image-contents.sh`.
- [x] **The daily vulnerability watch stays** (2026-12-14). `.github/workflows/daily-vulnerability-watch.yml`.
- [x] **A release needs a commit on `main` with passing checks, and the owner's approval before anything is signed or pushed** (2026-12-13). `eligibility` and `approval` in `.github/workflows/release.yml`, #67.
- [ ] **Pull requests that change the pinned tools scan them** (2026-12-13). Not on `main`: only the daily watch passes `tools: true`.
- [ ] **The 30-minute load gate runs again with priorities on** (2026-12-13). No such run is recorded in STATUS.md.
- [x] **Stay on Vite 7** (2026-12-22). Vite 8 brings in an MPL-2.0 dependency.
- [x] **Move to Go 1.27** (2026-12-24). Replaces "stay on Go 1.26" (2026-12-22). #100.

## Releases

- [x] **Images are published to GitHub's registry only, and a release starts when the owner tags `main`** (2026-12-13). `.github/workflows/release.yml`. No tag exists yet.

- **v0.1.0 goes to a few testers the owner knows, on 2027-01-03. If it runs late, features are cut and the date stays** (2026-12-25). The features are in the [release plan](RELEASE_PLAN.md).
- **Everything in v0.1.0 is finished, with nothing half built, before work on the next version starts** (2026-12-27).
- **Ship the redesign with host onboarding, and S1 to S6. Then the report, then Red Hat packages, if there is time. Live TLS checks and the threat canvas move to v0.2** (2026-12-25). File paths on findings were in the first group until they moved to v0.2 (2026-12-27).
- **No new features go into v0.1.0 after 2026-12-31** (2026-12-25).

## How we work

The working rules are in [AGENTS.md](../AGENTS.md). These are the decisions behind the ones that changed.

- **A pull request covers a whole feature or a related group of fixes** (2026-12-25). Replaces "group related fixes" (2026-12-15) and "one slice per pull request".
- **Small choices inside the given work are the agent's, listed in the pull request; scope, ratings and expected answers are the owner's** (2026-12-28). Replaces the standing direction of 2026-12-14 in STATUS.md.
- **Two pull requests never change the same files at the same time** (2026-12-17).
- **Instructions and repository text say "the owner", and never name a coding agent** (2026-12-16).
- **New work waits until the owner sets the priorities** (2026-12-16).

## Waiting for the owner

1. The "To settle" column of the [release plan](RELEASE_PLAN.md).
2. Hybrid key exchange: keep "acceptable", or make it unknown until the key combiner is checked?
3. SHA-1 and SHA-224: keep the "move to SHA-256 or SHA-3" advice while NIST still accepts them?
4. RC2: keep BSI's "deprecated", or mark it "not covered"?
5. `gss-*` SSH names: should the scanner read them?
6. Should a scope with revision 0, no detectors or 0-hour freshness be refused?
7. The license of the built-in rules, if they move to a repository of their own.

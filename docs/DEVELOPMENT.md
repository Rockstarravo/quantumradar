# Development and releases

Run these examples from the repository root. Substitute your paths, host names, IDs and release tag. Server examples show alternative starts using the same private database URL file and certificates.

## Standalone Linux collector (M1 development)

Build with Go 1.27.5 or newer, then run against a directory you are authorized to inspect.

```sh
go build -o collector ./cmd/collector
./collector -root /absolute/authorized/directory -exclude relative/private-dir
```

The current implementation reports X.509 certificates, public keys, a literal subset of OpenSSL, OpenSSH and nginx crypto settings, allowlisted installed dpkg package names, and allowlisted ELF64 linked library names as JSON. Repeat the optional `-exclude` flag for each root-relative file or directory to omit. Certificate and public key candidate files use `.crt`, `.cer`, `.pem`, `.der`, or `.pub`. OpenSSH single-line keys use `.pub`. Public PEM files use a `PUBLIC KEY` header, and certificate-only PEM bundles use `CERTIFICATE` blocks. Scanning requires Linux with `openat2` and procfs. Run it with least privilege. Linked ELF names describe declared dependencies. Add the optional repeatable `-pid` flag for explicitly authorized process-map inspection. It reads only Linux process maps and reports allowlisted mapped libraries as loaded evidence. Only opaque scan-local locators and aggregate process coverage appear in the report.

The report contains a scope-local traversal summary and opaque locators that change between separate scans. The process returns 0 for a complete scan of the implemented detectors, 1 for a partial or failed scan, and 2 for invalid arguments. See the engineering status for the rest of M1.

All standalone detector parsers use restricted subprocesses and require Linux seccomp support. A candidate that cannot be processed in the restricted worker is counted as an omission.

## Managed collector (M3 development)

The same binary can enroll with a server and then follow the server's plans for the asset scopes it is assigned, within a local policy:

```sh
install -d -m 0700 /var/lib/quantumradar
./collector enroll -state /var/lib/quantumradar -server https://server:8443 -ca server-ca.pem -authorization-file authorization.txt
./collector managed-run -state /var/lib/quantumradar -server https://server:9443 -ca server-ca.pem -policy /etc/quantumradar/policy.json
```

The authorization comes from `server admin create-enrollment` or the operator API. It is used once, and its file must not be readable by group or others. The state directory must be mode `0700` and owned by the collector's user. It holds the private key with its certificate, and a locator secret. Keep the directory: the locator secret makes each file's opaque locator stable across scans, and a new secret makes every finding look removed and found again. `managed-run` renews the certificate once half its lifetime has passed. It retries lost answers, `429`, `502`, `503` and `504` with backoff and `Retry-After`, and resends the same bytes, so the server acknowledges a repeat as a replay. Any exclusion, unreadable file or budget stop makes a scan partial, and a partial scan never removes findings. Process targets are not offered, because a process ID does not survive a restart. Exit status: 0 when every due plan was scanned completely and delivered, 1 for a partial scan, a transient failure, or a plan skipped for any reason other than `not_due`, 2 for invalid arguments or state, and 3 when the server refuses the collector or its certificate is not trusted.

The policy maps the selector handles a scope may name to roots on this host, for example `{"selectors":{"etc":{"root":"/etc","exclude":[]}}}`. The server never sees these paths. The policy file must not be writable by group or others, and must belong to root or the collector's user. `managed-run` fetches plans from `GET /v1/collector/plans`, one per active scope revision of each host asset the collector is assigned to. It runs each plan that is due. A plan is skipped, and reported on its own output line, when it is not yet due (`not_due`), names any handle the policy does not list (`selector_not_permitted`), names roots that are the same directory or lie inside one another, also through symbolic links (`overlapping_selectors`; a selector marked `"default": true` that is a link into another root is read there instead, and one that does not exist is left out), or asks for a detector this build lacks (`detector_unsupported`). A scope that names several handles is scanned across all their roots as one scan. The roots share the scan's time limit and its 10,000-observation budget; each may hold up to 200,000 entries, and coverage counts add up only where every root's count is known. Each root's locators are keyed by its handle as well, so the same relative path under two roots is two findings. A single-handle scope keys locators as before. Only the detectors a scope asks for are uploaded. A new revision is due immediately. Legacy scopes without a scan interval become due half a freshness window after the last complete or partial full scan. See [Scan schedules](OPERATING.md#scan-schedules). Exclusions in the policy still make a scan partial. Run it from a timer; it runs each due plan once and exits.

`managed-run` and `source-upload` keep every finished scan in a spool under the state directory (`spool/`, mode `0700`) until the server acknowledges it, so a scan taken while the server is down is not lost. Each run first delivers what earlier runs left, oldest first, then scans. A restart resumes after the last acknowledged step, and anything resent carries the same bytes, so the server sees a replay. Each stored step is checked against a SHA-256 recorded when it was spooled, and strictly validated, before anything of that scan is sent.
- **Discarded and reported**: a scan the server can never accept (any other `4xx`, or `asset_not_assigned` once the asset's assignment has ended), one that is damaged, and one older than seven days, the server's own expiry for open scans.
- **Kept for the next run**: anything after a server error, a transient failure or a refused collector. The run stops delivering. After a transient failure it asks for no plans and tries one heartbeat, once and quietly, so the console can show what waits; a refused collector sends none.
- **Paused**: a scope is not scanned again while an earlier scan of it waits (`spooled`), nor while the spool is at its limit (`spool_full`). A scan that would take the spool past its limit is reported and not kept. `-spool-mib` sets the limit in MiB: default 256, at most 2047.

The heartbeat reports the spool's size, the last scan delivered, how many scans wait and when the oldest was saved, the scans removed unsent since the server last heard from the collector, by reason (`expired`, `damaged`, `refused`; at most 20 reasons listed), and a fixed code for the last thing that went wrong (`rejected`, `server_untrusted`, `server_refused`, `unavailable`, `stopped`, `spool_full`, `failed`). These are counts, times and codes only. The collector forgets the removed scans only after the server acknowledges the heartbeat that reported them. A server older than these fields refuses them; the collector then sends the older form and says so once.

The server turns this into one state per collector, the same everywhere (`GET /v1/collectors`, its `state` filter and `GET /v1/collectors/summary`, the console, `quantumradar doctor`), worst first: `refused` (suspended, revoked, or its certificate refused), `dropping` (scans removed unsent in the last 7 days), `never_connected`, `offline` (not heard from for 24 hours), `late` (30 minutes, two missed 15-minute runs), `behind` (scans waiting) and `healthy`. The console's Collectors page shows it as a chip; a collector's Details drawer says what is wrong, what Quantum Radar is already doing, and one next step, such as a command to copy. Home and Fleet count the collectors that need attention. `quantumradar doctor` and System health warn when a waiting scan is within 2 days of expiring, when waiting scans fill over 80% of the default 256 MiB, or when a collector dropped scans in the last 7 days, naming up to 5 hosts.

The last output line summarises the spool, for example `{"spool":{"delivered":[],"discarded":[],"pending":1,"bytes":1584}}`, and the exit status is 1 whenever a scan is still pending or was discarded.

### Uploading source scans

The source scanner has no network access, so the collector uploads its reports. Each repository asset scope gets its own locator key, so a file keeps its locator from one commit to the next, and the server can tell an unchanged file from a removed one:

```sh
./collector source-key -state /var/lib/quantumradar -asset ASSET-UUID -scope SCOPE-UUID -out /run/qr/source.key
scanner -repo /srv/repo -commit FULL-COMMIT-HASH -locator-key /run/qr/source.key > report.json
./collector source-upload -state /var/lib/quantumradar -server https://server:9443 -ca server-ca.pem \
  -asset ASSET-UUID -scope SCOPE-UUID -revision 1 -report report.json
```

`source-key` creates the key file with mode `0600` and never overwrites one; the scanner refuses a key file that group or others can read. In the Compose scanner, mount the key file read-only. The key is derived from the scope's locator key under its own label, so the scanner, which reads untrusted repositories, never holds the key that blinds host paths. Without `-locator-key` the scanner keys locators per scan, as before, and `source-upload` refuses such a report. It also refuses a report keyed for another scope, a report whose times are implausible, and anything that is not a scanner report or would not pass the server's validation, all before anything is spooled. The asset must be a `repository` asset assigned to the collector. The scope's detectors should be the five source detectors (`go-stdlib`, `python-api`, `java-api`, `dependency-manifest`, `source-config`). The scan's identifier is derived from the scope key, the revision and the report, so uploading the same report twice is acknowledged as a replay, not counted again. A skipped, failed or partly parsed file makes the scan partial, and a partial scan never removes findings. Delivery, spooling, output and exit status are as for `managed-run`, without its skipped plans.

## Inventory server (M3 development)

`cmd/server` runs the collector protocol against PostgreSQL 16. It applies migrations at startup.

```sh
go build -o server ./cmd/server
export QR_DATABASE_URL_FILE="$PWD/server/database-url"  # or set QR_DATABASE_URL
asset=$(cat /proc/sys/kernel/random/uuid)
scope=$(cat /proc/sys/kernel/random/uuid)
./server admin register-asset -id "$asset" -kind host -namespace site -external-id host-1 -display host-1
./server admin put-scope -asset "$asset" -scope "$scope" -revision 1 -selectors etc -detectors x509-certificate
./server admin create-enrollment -asset "$asset"   # prints a one-use authorization; deliver it out of band
./server serve -issuer-chain issuer.pem -issuer-key issuer.key -tls-cert server.pem -tls-key server.key -client-ca root.pem
```

The server runs a worker to turn sealed scans into findings. Add [separate workers](OPERATING.md#separate-workers) as needed, or start the server with `-worker=false` to run only separate workers. Workers also expire abandoned scans and mark unseen findings stale:

```sh
go build -o worker ./cmd/worker
./worker   # uses QR_DATABASE_URL
```

A scan whose projection fails ten times is left unapplied and does not hold back later scans of its scope: they are applied without it, and a later complete scan still decides removals from its own coverage. The worker logs the scan's ID. `GET /v1/scans/{scanId}` reports `"projection": "failed"`, and `GET /v1/coverage` counts such scans in `projectionFailed`. Once the cause is fixed, `./server admin retry-projection -scan "$asset"` queues it again. If later scans were applied meanwhile, it is kept as late input and does not rewrite newer state.

### Operator API (Keycloak)

The operator listener starts when the OIDC flags are given. It serves `GET /v1/findings`, `GET /v1/coverage` and `GET /v1/scans/{scanId}` to callers with a Keycloak access token whose realm roles include `quantumradar-viewer` or a higher role:

```sh
./server serve -issuer-chain issuer.pem -issuer-key issuer.key -tls-cert server.pem -tls-key server.key -client-ca root.pem \
  -oidc-issuer https://localhost:8843/realms/quantumradar \
  -oidc-audience quantumradar-api \
  -oidc-jwks-url https://localhost:8843/realms/quantumradar/protocol/openid-connect/certs \
  -oidc-ca keycloak-ca.pem   # only if Keycloak uses a private CA; listens on :10443
```

Each finding names its detector, evidence type, artifact kind and identity (the algorithm or library that tells it apart from others in the same artifact), with when it was first and last seen. It also carries the sanitized facts of its latest observation: detector version, source, confidence, line, algorithm, purpose, key size, curve, library and library version. Facts a detector did not report are `null`. Locators stay opaque and are not repeated. Once retention has removed the observation, `evidence` is `null` and the finding stays.

Signing keys are fetched from the key set URL and trusted for at most five minutes before being fetched again, at most once every ten seconds. A key Keycloak withdraws stops verifying within five minutes. If Keycloak cannot be reached, the last key set keeps working for up to an hour after it was fetched; after that, requests get `503` until Keycloak answers again.

With `quantumradar-operator`, callers can also manage the fleet: `PUT /v1/assets/{id}`, `PUT /v1/assets/{id}/scopes/{scopeId}`, `POST` and `DELETE` on `/v1/assets/{id}/enrollments`, `PUT /v1/collectors/{id}/status`, `PUT` and `DELETE` on `/v1/collectors/{id}/assignments/{assetId}`, `GET /v1/collectors`, `GET /v1/assets`, `GET /v1/assets/{id}/enrollments/{enrollmentId}` (whether a collector has used an enrollment yet, never the authorization) and `GET /v1/install`. `GET /v1/assets` lists each asset with its active scope revisions and the collectors whose assignment is in force. It returns at most 100 of each per asset and says when more were left out. `quantumradar-administrator` adds `GET /v1/audit`. Every write is audited under the caller's identity and request ID, including denied and failed attempts. Asset names, selector handles and detectors are tokens of up to 96 characters from `A-Z a-z 0-9 _ . : -`; the `admin` commands follow the same rule.

Browser login for the console is enabled with three more flags. Keycloak generates the `quantumradar-web` client secret; save it in a file only the server's user can read:

```sh
./server serve -issuer-chain issuer.pem -issuer-key issuer.key -tls-cert server.pem -tls-key server.key -client-ca root.pem -oidc-issuer https://localhost:8843/realms/quantumradar -oidc-audience quantumradar-api -oidc-jwks-url https://localhost:8843/realms/quantumradar/protocol/openid-connect/certs -oidc-ca keycloak-ca.pem \
  -oidc-client-id quantumradar-web \
  -oidc-client-secret-file web-client.secret \
  -public-origin https://localhost:10443   # the operator listener as browsers reach it
```

`GET /auth/login` signs in through Keycloak and sets an HttpOnly session cookie (30 minutes idle, 8 hours at most). Writes made with the cookie must send the `__Host-qr_csrf` cookie's value in `X-CSRF-Token`, from the same origin. `POST /auth/logout` ends the session and `GET /auth/session` reports who is signed in. Reads that send `QR-Background: 1` (the console's timed refreshes) do not count as activity, so a page left open still signs out after 30 idle minutes. Every operator response carries `Strict-Transport-Security` and a `Permissions-Policy` that turns off camera, microphone, location and other unused browser features. `GET /.well-known/security.txt` says how to report a vulnerability; see [SECURITY.md](../SECURITY.md).

### Console

The web console in `web/` is a view over the operator API. It opens on a Home page with a "Get started" checklist that tracks setup from the inventory itself: register a host, choose what to scan, install a collector, the first scan, the first findings. The next step has a button that goes straight to it, and every empty page says what is missing and links to the step that fixes it. Fleet's "Add a host" wizard asks for the host's name, what to look for (checkboxes with plain descriptions, the usual ones ticked), and which folders to read. It shows the `policy.json` the host needs, then registers the host with its first scope and offers an enrollment. Scope revisions are numbered automatically, and collectors are assigned from a list of the enrolled ones. The console also shows coverage, findings and scan status. Operators also get a Fleet section, to register assets, add and revise scopes, assign collectors and issue or revoke enrollments, and can change a collector's status. Every write sends the session's CSRF token, and the server checks it again with the request's origin and the caller's role. An enrollment's authorization is shown once and kept only in the page's memory, until it is copied or for 60 seconds at most. Revoking a collector is final and asks for confirmation first. Administrators also get System health (`GET /v1/system/health`). It shows the checks `quantumradar doctor` makes from inside the server: when its certificates expire, the database schema, whether the worker keeps up, and collectors that have gone quiet. Each check says what to do. Build it once, then point the server at the build:

```sh
(cd web && npm ci --ignore-scripts && npm run build)
./server serve -issuer-chain issuer.pem -issuer-key issuer.key -tls-cert server.pem -tls-key server.key -client-ca root.pem -oidc-issuer https://localhost:8843/realms/quantumradar -oidc-audience quantumradar-api -oidc-jwks-url https://localhost:8843/realms/quantumradar/protocol/openid-connect/certs -oidc-ca keycloak-ca.pem -oidc-client-id quantumradar-web -oidc-client-secret-file web-client.secret \
  -public-origin https://localhost:10443 -web-root "$PWD/web/dist"
```

To fill in the console's install command, give the server `-collector-ca FILE` (the CA certificate collectors trust for the server's TLS; `public/ca.pem` in a quickstart) and `-collector-release vX.Y.Z` (or `vX.Y.Z-rc.N` for a trial release). `-collector-host` names the server as hosts reach it; it defaults to the host name in `-public-origin`. Operators read these from `GET /v1/install`; the console asks for anything not set. The server accepts only certificates in the CA file and re-encodes them, so nothing else in it can reach a browser.

`-web-root` needs browser login. The server then serves `/`, which is `index.html`, and the files directly under `/assets/` to anyone, because they hold no data. Every read the console makes is authenticated with the session cookie, and every other path still needs credentials. The page runs under its own Content-Security-Policy:
- only scripts, styles and connections from the same origin;
- no inline code;
- no framing;
- no base URL;
- forms post only to the same origin.

The page is revalidated on each load, and asset files, whose names carry a content hash, are cached. The console signs in through `/auth/login` and signs out with the CSRF token. It lets each role see only what that role may read, and shows a refused request's code and request ID, never its content. `npm test` runs the console's tests, and `npm run build` typechecks and builds.

The quickstart runs Keycloak 26.8.3 with the realm in `deploy/keycloak/quantumradar-realm.json`, rendered by `server init -realm` with the console client's secret and the first administrator. The realm defines the three roles (`quantumradar-viewer`, `quantumradar-operator`, `quantumradar-administrator`). It also defines a PKCE login client (`quantumradar-cli`), the server's browser-login client (`quantumradar-web`) and a service-account client (`quantumradar-automation`). Both add the `quantumradar-api` audience. The realm file in the repository creates no users and stores no client secrets. When the server reaches Keycloak under another name than browsers do, as in Compose, `-oidc-token-url` sets the token endpoint; tokens still carry the issuer browsers use.

`issuer.pem` holds the collector-issuing intermediate certificate, plus any further intermediates. Never include the root. `root.pem` is the trust root used to verify collector certificates. Enrollment listens on `:8443` with server TLS only. All other collector routes listen on `:9443` and require mutual TLS. A collector renews with `POST /v1/collector/certificate` and a CSR for a new key once half its certificate's lifetime has passed. Every listener answers `429` with `Retry-After` when a budget is spent: per source address on enrollment and before operator token checks, per certificate for collectors, and per token subject for operators. Database integration tests need `QR_TEST_DATABASE_URL`, a server URL whose role may create databases. The zero-false-removal gate (`TestZeroFalseRemovals`) replays 20 seeded random scan histories by default. Set `QR_REMOVAL_GATE_RUNS` for a longer run, or `QR_REMOVAL_GATE_SEED` to replay one history. The load gate runs outside the test suite: `scripts/load/lab-run.sh WORKDIR` builds the server, worker and `loadgen`, starts them against the dedicated database in `QR_DATABASE_URL`, enrolls 100 collectors over the real enrollment listener and drives 1,000 observations per second for 30 minutes after seeding 1M observations. It writes `report.json` and exits 1 if p95 acknowledgement reaches 500 ms, p95 projection lag reaches 60 s, the rate falls below 99% of the target, or any upload fails or observation is duplicated. `loadgen` and its lab PKI are for test machines only and are not in any image. See the engineering status for what M3 still lacks.

## Quality gates

Every pull request, and every push to `main`, runs the CI workflow once. Its stages are:
- **Checks**: formatting, module hygiene, `go vet`, `staticcheck`, `golangci-lint`, console lint and formatting, `gitleaks` over the history, and lint for workflows (`actionlint`, `zizmor`), shell scripts and the Dockerfile.
- **Tests**: the Go suite against PostgreSQL 16 on amd64 and arm64, the coverage floor, the collector's resource profile, and the console.
- **Security**: `govulncheck`, OSV-Scanner with the license allowlist, `go-licenses`, and Trivy for secrets and configuration.
- **Build**: the release binaries for both architectures with GoReleaser, built twice to prove them reproducible and checked to be exactly what a release publishes; and the scanner image with its acceptance run and Trivy scan.
- **End to end**: `docker compose up` from a clean checkout; browser tests in Chromium through the real Keycloak (`e2e/`), with axe accessibility checks and a fail on any CSP violation; a second start that must change nothing; a stop and a new start that must keep the sign-in; `deploy/collector/install.sh` on the runner under real systemd, whose first scan of the default folders must not fail and must give findings from more than one of them, followed by its check, upgrade and uninstall; and a one-minute load smoke. The server image is scanned with Trivy.

Branch protection needs only **✅ All required checks**. A daily vulnerability watch opens an issue when a new advisory affects `main`, without turning `main` red. [CONTRIBUTING.md](../CONTRIBUTING.md) lists every check, why it exists and how to run it locally. `make ci` runs most of them.

## Releases

The owner can rehearse with `vX.Y.Z-rc.N` or ship with `vX.Y.Z`. Both use `.github/workflows/release.yml`. The tagged commit must be on `main` with successful CI and CodeQL push runs. Configure the `release` environment to require the owner's approval before any build can sign or push. Candidates use the same checks, signatures and attestations as stable releases. GitHub marks them as pre-releases and excludes them from Latest. Stable notes include every commit since the preceding stable release, or the whole history for the first release.

### Rehearsal

For a local check without publishing, run `make release-snapshot` and `make reproducible` on a clean committed checkout. The first command is an alias for `make build`. It puts unsigned assets in `dist/release/`. Snapshot versions can differ from the tagged binaries.

For a **live rehearsal**, the owner chooses a fresh candidate number and confirms the environment protection and successful runs on the exact commit. These commands start a real publication.

```sh
git fetch origin main
tag=v0.1.0-rc.1
git tag -a "$tag" origin/main -m "Rehearse $tag"
git push origin "refs/tags/$tag"
```

Review the SHA and approve the pending release deployment in Actions. Review any further deployment prompt at publication. Check the GitHub release is a pre-release, the previous Latest is unchanged and both image tags have amd64 and arm64 manifests. Download into a fresh directory.

```sh
gh release view "$tag" --json tagName,isPrerelease
mkdir "$tag" && cd "$tag"
gh release download "$tag" --repo Rockstarravo/quantumradar
```

The release publishes these assets.

- `server`, `worker`, `collector` and `quantumradar` (the admin tool) for Linux amd64 and arm64, built by GoReleaser (`.goreleaser.yaml`), with `collector-install.sh`
- `LICENSE` and `THIRD_PARTY_NOTICES.txt` alongside the plain binaries
- `SHA256SUMS` covering the eight binaries, installer and both legal files, with its Sigstore signature `SHA256SUMS.sigstore.json`
- `quantumradar-sbom.cdx.json`, a CycloneDX SBOM of the Go modules and the console's packages
- the images `ghcr.io/rockstarravo/quantumradar-server` and `ghcr.io/rockstarravo/quantumradar-scanner`, for amd64 and arm64 under one tag, each signed with Sigstore.

### Verification and cleanup

Every binary and image also has attested build provenance and an SBOM. Signing uses the workflow's short-lived GitHub identity, so there is no key to keep or leak. Set `tag` to the exact downloaded release as above. Verify the signature before checking the complete download.

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Rockstarravo/quantumradar/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check SHA256SUMS
gh attestation verify collector-linux-amd64 --repo Rockstarravo/quantumradar
for component in server scanner; do
  image="ghcr.io/rockstarravo/quantumradar-$component:$tag"
  docker buildx imagetools inspect "$image"
  cosign verify "$image" \
    --certificate-identity "https://github.com/Rockstarravo/quantumradar/.github/workflows/release.yml@refs/tags/$tag" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  gh attestation verify "oci://$image" --repo Rockstarravo/quantumradar
done
```

Use `quantumradar setup -release "$tag"` with the usual setup arguments and `deploy/collector/install.sh --version "$tag"` with the usual enrollment arguments. The console's install command accepts a release candidate as well, and setup passes it on as it does a stable release, so the console offers the candidate's install command.

After the rehearsal, record the run and digests. From the download directory, return to the checkout and confirm the candidate name before deleting the GitHub pre-release and its remote and local tags.

```sh
cd ..
if [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+-rc\.[0-9]+$ ]]; then
  gh release delete "$tag" --cleanup-tag
  git tag -d "$tag"
fi
```

GitHub release deletion leaves GHCR images in place. In each package's version list, review the candidate and its `-amd64` and `-arm64` tags. Remove only candidate-exclusive versions. Keep any digest shared with a stable release. Use a new number for the next rehearsal.

To reproduce all files listed in `SHA256SUMS`, build the tool with `make "$PWD/.bin/goreleaser"` and run `GORELEASER_CURRENT_TAG="$tag" .bin/goreleaser release --clean --skip=publish,sign` on a clean checkout of the tag. The collector and admin tool embed their version. `make reproducible` builds the current commit twice in different folders and compares. The images are not bit-for-bit reproducible, because they take Debian's security updates when they are built; their provenance records how each was made.

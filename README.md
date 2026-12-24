# quantumradar

[![CI](https://github.com/Rockstarravo/quantumradar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Rockstarravo/quantumradar/actions/workflows/ci.yml?query=branch%3Amain)
[![CodeQL](https://github.com/Rockstarravo/quantumradar/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Rockstarravo/quantumradar/actions/workflows/codeql.yml?query=branch%3Amain)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Rockstarravo/quantumradar/badge)](https://scorecard.dev/viewer/?uri=github.com/Rockstarravo/quantumradar)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

An open-source, vendor-agnostic platform for cryptographic discovery, inventory, quantum vulnerability assessment, and post-quantum readiness.

## Quickstart

With Docker and Compose v2, one command starts QuantumRadar itself: PostgreSQL, the server with the console, a worker and Keycloak.

```sh
docker compose up -d && docker compose logs -f welcome
```

The `welcome` step prints the console's address, `https://localhost:10443`, and the first password of the `admin` user. Keycloak asks for a new password at the first sign-in. No host is registered yet: add one in the console (Fleet, Add a host) and install its collector, as in production. `docker compose down -v` removes everything, data included.

### Preflight check

To check the whole path on this machine before adding real hosts, start the quickstart with the `preflight-check` profile:

```sh
docker compose --profile preflight-check up -d
```

It adds one host, `preflight-test-host`, in a container of its own, by the same steps an operator follows: the host and its scope are registered, an enrollment is issued, and the host's collector enrolls with it, receives its own client certificate and connects to the server with it. It then scans that container's `/etc` every 15 minutes, as an installed collector's timer does, and its findings appear in the console within a minute or two. A scan of `/etc` usually ends Partial, and the console says why: symbolic links are never followed and some files, such as `/etc/shadow`, cannot be read by the collector's user.

The first start runs `server init`. It generates the following into a Docker volume:
- a development TLS root, `public/ca.pem`, and certificates for the server and Keycloak;
- the CA that issues collector certificates;
- the database password, the console's client secret and the admin's first password.

The roots' private keys are not kept. Each service gets only its own files, and every port listens on 127.0.0.1 only. Your browser warns about the development certificate until you trust `public/ca.pem`. Save it with `docker compose cp server:/config/public/ca.pem quantumradar-ca.pem`. The quickstart is for evaluation; for real use, see [Production](#production).

To skip the build, use a published image: `QR_IMAGE=ghcr.io/rockstarravo/quantumradar-server:vX.Y.Z docker compose up -d --no-build`. Each release also publishes `server`, `worker`, `collector` and `quantumradar` binaries for Linux amd64 and arm64, with a signed `SHA256SUMS` file; see [Releases](#releases).

### Scan schedules

In Fleet, select **Add a host** or **Manage** and choose the scan frequency for each host scope. New scopes in the console default to 24 hours. The choices of 1, 6, 12, 24 and 168 hours (weekly) give freshness limits of 2, 8, 15, 30 and 210 hours respectively. The grace period is 25% rounded up to whole hours. A scope revision starts with an immediate scan, then follows fixed intervals anchored at its creation or an optional daily time in UTC. A late collector catches up once. Partial and failed scans do not postpone a due scan.

**Scan now** queues a request for an assigned collector. The collector checks for due work on its existing timer (15 minutes by default). Offline hosts wait until they reconnect. Requests coalesce until a complete full scan is sealed. An extra scan preserves fixed slots. Existing legacy scopes retain their rolling schedule until you select a frequency. Keep the check-in interval shorter than the scan interval.

Operators can include `scanHours` and optional `dailyUTC` (HH:MM for 24 hours) with the corresponding `freshnessHours` in a scope revision. Omitting the interval uses legacy timing. To queue an existing plan, send an empty POST to `/v1/assets/{assetId}/scopes/{scopeId}/scan`. HTTP 202 acknowledges queuing only. The usual collector assignments and local policy still apply.

### Add a host

The quickest way is the console: Fleet → "Add a host". Its last step shows a command to paste on the host, already filled in with the server's address, its CA certificate, the release and the host's folders. It also issues an enrollment and waits, live, until the collector enrolls; the server then assigns that collector to the host. The command downloads `collector-install.sh` and checks it against the release's `SHA256SUMS` before running it. The installer then asks for the enrollment authorization at the terminal, without showing it, so it never appears on a command line, on screen or in the shell history. The console clears the authorization from the page once you copy it, or after 60 seconds.

Without the console, register the host and its scope with `server admin` and issue an enrollment. Then, on the host, as root:

```sh
sudo sh install.sh --server SERVER-HOST --ca quantumradar-ca.pem --authorization-file authorization.txt \
  --version vX.Y.Z --selector etc=/etc
```

`--ask-authorization` instead of `--authorization-file` asks for it at the terminal. Either way it is only needed the first time: a host that is already enrolled is not asked again.

`deploy/collector/install.sh` does the following:
- downloads that release's collector and checks it against the release's `SHA256SUMS`, or installs a binary you give with `--binary FILE --sha256 HEX`;
- creates the `quantumradar-collector` system user and its private state directory;
- writes `/etc/quantumradar/policy.json` from the `--selector handle=root` options;
- enrolls once, reading the authorization from its file or the terminal, never from the command line;
- installs a hardened systemd service with a timer that runs `managed-run` every 15 minutes (`--interval`);
- checks the result before starting the timer, and exits non-zero if the check finds a problem.

The same script looks after the collector afterwards:

| Command | What it does |
| --- | --- |
| `sudo sh install.sh --check` | Tests the installed collector without scanning or changing its settings: its enrollment and certificate, the CA, `policy.json` and each folder, and that the server answers it. It also tests each assigned scope against the policy, says how many scans wait to be sent or were removed unsent, and sends the server a heartbeat so the console shows the same. Each line starts with `ok`, `warn` or `FAIL` and says what to do. Exit status 0 means ready to scan (warnings allowed), 1 means problems to fix, and 3 means the server refused this collector. |
| `sudo sh install.sh --upgrade --version vX.Y.Z` | Replaces the binary, checked against the release's `SHA256SUMS` (or `--binary FILE --sha256 HEX`), keeps the enrollment, settings and spool, then runs the check. |
| `sudo sh install.sh --uninstall` | Stops and removes the service, timer, binary and `/etc/quantumradar`. The enrollment and spool stay in `/var/lib/quantumradar`, so installing again needs no new enrollment. |
| `sudo sh install.sh --uninstall --purge` | Also deletes the enrollment, the spool and the `quantumradar-collector` account. Revoke the collector in the console (Collectors) too, so its certificate is no longer accepted. |

These modes keep the installed settings and refuse options that would change them.

To check a server, run `quantumradar doctor` with the flags `server serve` is given (in the quickstart, simply `docker compose exec server quantumradar doctor`). It starts nothing and changes nothing. `server doctor` does the same and stays for existing scripts. It checks:
- the issuer, TLS and client CA files, and when each expires;
- whether collectors' certificates will verify;
- the database and its schema version;
- whether the worker is keeping up, and any scans whose findings could not be updated;
- collectors that have not been heard from in a day;
- Keycloak's key set.

Each line starts with `ok`, `warn` or `FAIL`, and the command exits 1 if any check failed.

By default the collector cannot read files that only root can read; it skips them and reports the scan as partial. `--read-all` gives it `CAP_DAC_READ_SEARCH` instead. For a quickstart reached from another machine, set `QR_EXTRA_HOSTS="name-or-address ..."` on the first `docker compose up` to add those names to the server's certificate, and publish the ports beyond 127.0.0.1.

## Production

In production, QuantumRadar runs the server and the worker from the signed release image with Docker Compose. You bring:
- a DNS name for the server, with a TLS certificate, its key and the CA that signed it;
- a CA for collector certificates: the issuing intermediate's chain and key, and the root;
- PostgreSQL 16, and a file holding its URL;
- a Keycloak realm made from `deploy/keycloak/quantumradar-realm.json`, and the `quantumradar-web` client's secret in a file.

Download `quantumradar` for your machine from the release and check it, as in [Releases](#releases). Then run, as the user who will run the service:

```sh
quantumradar setup -dir quantumradar
```

It asks for each of these, one at a time, and checks each answer before the next question:
- the certificate covers the name, is current and chains to the CA;
- the key matches the certificate;
- the collector issuer chains to the root;
- the database URL does not point at the container itself;
- Keycloak's discovery document names exactly that realm.

A wrong answer is explained and asked again. Every answer can also be a flag; `quantumradar setup -h` lists them, and `-no-input` never asks. Setup then writes the folder, which must be new or empty, so that only you can read it. It holds `compose.yaml`, `.env`, and the server's and the worker's own files. It checks that folder with `quantumradar doctor` and prints the last steps:

```sh
cd quantumradar
docker compose up -d
docker compose exec server quantumradar doctor
```

In Keycloak, add `https://NAME:10443/auth/callback` to the `quantumradar-web` client's redirect URIs. Then sign in at `https://NAME:10443/`. A database or Keycloak on the same machine is reachable from the containers as `host.docker.internal`.

The containers run as the user who ran setup, read-only, with no Linux capabilities. Each mounts only its own folder. The Compose project is `quantumradar-production`, so it never mixes with the quickstart. To upgrade:
1. Set `QR_VERSION` in `.env`.
2. Run `docker compose pull && docker compose up -d`.

The server applies database migrations when it starts. To check the image before you run it:

```sh
cosign verify ghcr.io/rockstarravo/quantumradar-server:vX.Y.Z \
  --certificate-identity "https://github.com/Rockstarravo/quantumradar/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`scripts/ci/production-check.sh` installs this way end to end in CI: setup, `docker compose up`, then doctor inside the server.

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

The same binary can enroll with a server and upload scans of one assigned asset scope.

```sh
install -d -m 0700 /var/lib/quantumradar
./collector enroll -state /var/lib/quantumradar -server https://server:8443 -ca server-ca.pem -authorization-file authorization.txt
./collector managed-scan -state /var/lib/quantumradar -server https://server:9443 -ca server-ca.pem \
  -asset ASSET-UUID -scope SCOPE-UUID -revision 1 -root /absolute/authorized/directory
```

The authorization comes from `server admin create-enrollment` or the operator API. It is used once, and its file must not be readable by group or others. The state directory must be mode `0700` and owned by the collector's user. It holds the private key with its certificate, and a locator secret. Keep the directory: the locator secret makes each file's opaque locator stable across scans, and a new secret makes every finding look removed and found again. `managed-scan` renews the certificate once half its lifetime has passed. It retries lost answers, `429`, `502`, `503` and `504` with backoff and `Retry-After`, and resends the same bytes, so the server acknowledges a repeat as a replay. The scope's detectors must be the five file detectors (`x509-certificate`, `public-key`, `crypto-config`, `dpkg-installed`, `elf-needed`). Any exclusion, unreadable file or budget stop makes the scan partial, and a partial scan never removes findings. Process targets are not offered, because a process ID does not survive a restart. Exit status: 0 for a complete upload, 1 for a partial scan or a transient failure, 2 for invalid arguments or state, and 3 when the server refuses the collector or its certificate is not trusted.

With a local policy, the collector can follow the server's plans instead of being told what to scan:

```sh
./collector managed-run -state /var/lib/quantumradar -server https://server:9443 -ca server-ca.pem -policy /etc/quantumradar/policy.json
```

The policy maps the selector handles a scope may name to roots on this host, for example `{"selectors":{"etc":{"root":"/etc","exclude":[]}}}`. The server never sees these paths. The policy file must not be writable by group or others, and must belong to root or the collector's user. `managed-run` fetches plans from `GET /v1/collector/plans`, one per active scope revision of each host asset the collector is assigned to. It runs each plan that is due. A plan is skipped, and reported on its own output line, when it is not yet due (`not_due`), names any handle the policy does not list (`selector_not_permitted`), names roots that are the same directory or lie inside one another, also through symbolic links (`overlapping_selectors`), or asks for a detector this build lacks (`detector_unsupported`). A scope that names several handles is scanned across all their roots as one scan. The roots share the scan's time limit and its 10,000-observation budget, and coverage counts add up only where every root's count is known. Each root's locators are keyed by its handle as well, so the same relative path under two roots is two findings. A single-handle scope keys locators as before. Only the detectors a scope asks for are uploaded. A new revision is due immediately. Legacy scopes without a scan interval become due half a freshness window after the last complete full scan. See [Scan schedules](#scan-schedules). Exclusions in the policy still make a scan partial. Exit status is as for `managed-scan`, plus 1 when a plan was skipped for any reason other than `not_due`. Run it from a timer; it runs each due plan once and exits.

Both commands keep every finished scan in a spool under the state directory (`spool/`, mode `0700`) until the server acknowledges it, so a scan taken while the server is down is not lost. Each run first delivers what earlier runs left, oldest first, then scans. A restart resumes after the last acknowledged step, and anything resent carries the same bytes, so the server sees a replay. Each stored step is checked against a SHA-256 recorded when it was spooled, and strictly validated, before anything of that scan is sent.
- **Discarded and reported**: a scan the server can never accept (any other `4xx`, or `asset_not_assigned` once the asset's assignment has ended), one that is damaged, and one older than seven days, the server's own expiry for open scans.
- **Kept for the next run**: anything after a server error, a transient failure or a refused collector. The run stops delivering. After a transient failure it tries one heartbeat, once and quietly, so the console can show what waits; a refused collector sends none.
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

`source-key` creates the key file with mode `0600` and never overwrites one; the scanner refuses a key file that group or others can read. In the Compose scanner, mount the key file read-only. The key is derived from the scope's locator key under its own label, so the scanner, which reads untrusted repositories, never holds the key that blinds host paths. Without `-locator-key` the scanner keys locators per scan, as before, and `source-upload` refuses such a report. It also refuses a report keyed for another scope, a report whose times are implausible, and anything that is not a scanner report or would not pass the server's validation, all before anything is spooled. The asset must be a `repository` asset assigned to the collector. The scope's detectors should be the five source detectors (`go-stdlib`, `python-api`, `java-api`, `dependency-manifest`, `source-config`). The scan's identifier is derived from the scope key, the revision and the report, so uploading the same report twice is acknowledged as a replay, not counted again. A skipped, failed or partly parsed file makes the scan partial, and a partial scan never removes findings. Delivery, spooling, output and exit status are as for `managed-scan`.

## Inventory server (M3 development)

`cmd/server` runs the collector protocol against PostgreSQL 16. It applies migrations at startup.

```sh
go build -o server ./cmd/server
export QR_DATABASE_URL=postgres://...   # or QR_DATABASE_URL_FILE=/path/to/a-private-file
./server admin register-asset -id <uuid> -kind host -namespace site -external-id host-1 -display host-1
./server admin put-scope -asset <uuid> -scope <uuid> -revision 1 -detectors x509
./server admin create-enrollment -asset <uuid>   # prints a one-use authorization; deliver it out of band
./server serve -issuer-chain issuer.pem -issuer-key issuer.key -tls-cert server.pem -tls-key server.key -client-ca root.pem
```

Run one or more workers next to the server to turn sealed scans into findings. Workers also expire abandoned scans and mark unseen findings stale:

```sh
go build -o worker ./cmd/worker
./worker   # uses QR_DATABASE_URL
```

A scan whose projection fails ten times is left unapplied and does not hold back later scans of its scope: they are applied without it, and a later complete scan still decides removals from its own coverage. The worker logs the scan's ID. `GET /v1/scans/{scanId}` reports `"projection": "failed"`, and `GET /v1/coverage` counts such scans in `projectionFailed`. Once the cause is fixed, `./server admin retry-projection -scan <uuid>` queues it again. If later scans were applied meanwhile, it is kept as late input and does not rewrite newer state.

### Operator API (Keycloak)

The operator listener starts when the OIDC flags are given. It serves `GET /v1/findings`, `GET /v1/coverage` and `GET /v1/scans/{scanId}` to callers with a Keycloak access token whose realm roles include `quantumradar-viewer` or a higher role:

```sh
./server serve ... \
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
./server serve ... \
  -oidc-client-id quantumradar-web \
  -oidc-client-secret-file web-client.secret \
  -public-origin https://localhost:10443   # the operator listener as browsers reach it
```

`GET /auth/login` signs in through Keycloak and sets an HttpOnly session cookie (30 minutes idle, 8 hours at most). Writes made with the cookie must send the `__Host-qr_csrf` cookie's value in `X-CSRF-Token`, from the same origin. `POST /auth/logout` ends the session and `GET /auth/session` reports who is signed in. Reads that send `QR-Background: 1` (the console's timed refreshes) do not count as activity, so a page left open still signs out after 30 idle minutes. Every operator response carries `Strict-Transport-Security` and a `Permissions-Policy` that turns off camera, microphone, location and other unused browser features. `GET /.well-known/security.txt` says how to report a vulnerability; see [SECURITY.md](SECURITY.md).

### Console

The web console in `web/` is a view over the operator API. It opens on a Home page with a "Get started" checklist that tracks setup from the inventory itself: register a host, choose what to scan, install a collector, the first scan, the first findings. The next step has a button that goes straight to it, and every empty page says what is missing and links to the step that fixes it. Fleet's "Add a host" wizard asks for the host's name, what to look for (checkboxes with plain descriptions, the usual ones ticked), and which folders to read. It shows the `policy.json` the host needs, then registers the host with its first scope and offers an enrollment. Scope revisions are numbered automatically, and collectors are assigned from a list of the enrolled ones. The console also shows coverage, findings and scan status. Operators also get a Fleet section, to register assets, add and revise scopes, assign collectors and issue or revoke enrollments, and can change a collector's status. Every write sends the session's CSRF token, and the server checks it again with the request's origin and the caller's role. An enrollment's authorization is shown once and kept only in the page's memory, until it is copied or for 60 seconds at most. Revoking a collector is final and asks for confirmation first. Administrators also get System health (`GET /v1/system/health`). It shows the checks `quantumradar doctor` makes from inside the server: when its certificates expire, the database schema, whether the worker keeps up, and collectors that have gone quiet. Each check says what to do. Build it once, then point the server at the build:

```sh
(cd web && npm ci --ignore-scripts && npm run build)
./server serve ... -oidc-client-id quantumradar-web -oidc-client-secret-file web-client.secret \
  -public-origin https://localhost:10443 -web-root "$PWD/web/dist"
```

To fill in the console's install command, give the server `-collector-ca FILE` (the CA certificate collectors trust for the server's TLS; `public/ca.pem` in a quickstart) and `-collector-release vX.Y.Z`. `-collector-host` names the server as hosts reach it; it defaults to the host name in `-public-origin`. Operators read these from `GET /v1/install`; the console asks for anything not set. The server accepts only certificates in the CA file and re-encodes them, so nothing else in it can reach a browser.

`-web-root` needs browser login. The server then serves `/`, which is `index.html`, and the files directly under `/assets/` to anyone, because they hold no data. Every read the console makes is authenticated with the session cookie, and every other path still needs credentials. The page runs under its own Content-Security-Policy:
- only scripts, styles and connections from the same origin;
- no inline code;
- no framing;
- no base URL;
- forms post only to the same origin.

The page is revalidated on each load, and asset files, whose names carry a content hash, are cached. The console signs in through `/auth/login` and signs out with the CSRF token. It lets each role see only what that role may read, and shows a refused request's code and request ID, never its content. `npm test` runs the console's tests, and `npm run build` typechecks and builds.

The quickstart runs Keycloak 26.8.2 with the realm in `deploy/keycloak/quantumradar-realm.json`, rendered by `server init -realm` with the console client's secret and the first administrator. The realm defines the four roles (`quantumradar-viewer`, `-analyst`, `-operator`, `-administrator`). It also defines a PKCE login client (`quantumradar-cli`), the server's browser-login client (`quantumradar-web`) and a service-account client (`quantumradar-automation`). Both add the `quantumradar-api` audience. The realm file in the repository creates no users and stores no client secrets. When the server reaches Keycloak under another name than browsers do, as in Compose, `-oidc-token-url` sets the token endpoint; tokens still carry the issuer browsers use.

`issuer.pem` holds the collector-issuing intermediate certificate, plus any further intermediates. Never include the root. `root.pem` is the trust root used to verify collector certificates. Enrollment listens on `:8443` with server TLS only. All other collector routes listen on `:9443` and require mutual TLS. A collector renews with `POST /v1/collector/certificate` and a CSR for a new key once half its certificate's lifetime has passed. Every listener answers `429` with `Retry-After` when a budget is spent: per source address on enrollment and before operator token checks, per certificate for collectors, and per token subject for operators. Database integration tests need `QR_TEST_DATABASE_URL`, a server URL whose role may create databases. The zero-false-removal gate (`TestZeroFalseRemovals`) replays 20 seeded random scan histories by default. Set `QR_REMOVAL_GATE_RUNS` for a longer run, or `QR_REMOVAL_GATE_SEED` to replay one history. The load gate runs outside the test suite: `scripts/load/lab-run.sh WORKDIR` builds the server, worker and `loadgen`, starts them against the dedicated database in `QR_DATABASE_URL`, enrolls 100 collectors over the real enrollment listener and drives 1,000 observations per second for 30 minutes after seeding 1M observations. It writes `report.json` and exits 1 if p95 acknowledgement reaches 500 ms, p95 projection lag reaches 60 s, the rate falls below 99% of the target, or any upload fails or observation is duplicated. `loadgen` and its lab PKI are for test machines only and are not in any image. See the engineering status for what M3 still lacks.

## How priority is decided

Each finding gets one priority: **High**, **Medium**, **Low** or **Unknown**. There is no numeric score. The rules (`internal/knowledge`, sources in [docs/RULE_SOURCES.md](docs/RULE_SOURCES.md)) say whether a use is vulnerable to a quantum computer and whether it is weak today. The assessment (`internal/assessment`) then ranks it, using what you say about the host.

**What you can say about a host**: how sensitive its data is, how many years that data must stay secret, whether the internet can reach the host, and how critical the host is. Anything you leave unset is taken from the default: the internet can reach the host, and its data must stay secret for 2 years. When a priority rests on a default, the finding is marked **assumed** and names what was assumed. Set the real value to remove the assumption.

**The rules, checked in order for each use of a key; the finding takes its highest priority:**

1. Weak today (deprecated or broken): **High**.
2. Vulnerable key exchange or encryption, for data that must stay secret 5 years or more: **High**. Traffic recorded now could be decrypted later, once a quantum computer exists.
3. Vulnerable signature on a critical host that the internet can reach: **High**.
4. Any other vulnerable signature: **Medium**.
5. Vulnerable key exchange or encryption, for data that must stay secret under 5 years: **Medium**.
6. Vulnerable, for an unknown or other use: **Medium**.
7. Not vulnerable to a quantum computer: **Low**. A TLS version on its own is also Low, and says "Version recorded. Key exchange and authentication still need verification.": the version alone is not a sign of safety.
8. Not enough to rank: **Unknown**. It is shown, never counted as safe.

So a vulnerable RSA certificate on a host you have not described is **Medium**. Set the host's data to need 5 or more years of secrecy and it becomes **High**.

**Deadlines** are shown on every vulnerable use that is still acceptable today. They come from NIST IR 8547:
- NIST deprecates quantum-vulnerable algorithms after 2030 and disallows them after 2035.

The earlier US federal dates (key exchange by 31 December 2030, signatures by 31 December 2031) bind only designated US federal systems. QuantumRadar cannot yet record that a host is one, so it does not show them.

Deadlines never change the priority: the same facts give the same priority on any day.

**Within a priority**, findings are listed in this order:
1. internet-facing hosts first, then internal, isolated and unknown;
2. more critical hosts first;
3. key exchange before signatures;
4. smaller keys first;
5. then host name and fingerprint.

**When findings are ranked**: the worker ranks a finding when it is first seen, when its facts change, when you change its host's context, and when a release brings new rules or a new policy. Until then the finding shows its previous priority, marked as waiting, or none yet. Findings with no evidence left are ranked again from the facts kept with their last assessment.

**In the console**: Findings opens with High first. Each finding shows its priority, marked "assumed" when it rests on a default; its details say why, what to move to and by when, and which rules decided. Operators describe each host under Fleet → Manage → "Describe for ranking".

**Through the API**: `PUT /v1/assets/{assetId}/context` (operator) records what you say about a host; each change sends the next revision number. `GET /v1/findings?sort=priority` lists High first, `priority=high` (or `medium`, `low`, `unknown`, `pending`) filters, and `GET /v1/findings/summary` counts current findings by priority. See [docs/api/openapi.yaml](docs/api/openapi.yaml).

## Quality gates

Every pull request, and every push to `main`, runs the CI workflow once. Its stages are:
- **Checks**: formatting, module hygiene, `go vet`, `staticcheck`, `golangci-lint`, console lint and formatting, `gitleaks` over the history, and lint for workflows (`actionlint`, `zizmor`), shell scripts and the Dockerfile.
- **Tests**: the Go suite against PostgreSQL 16 on amd64 and arm64, the coverage floor, the collector's resource profile, and the console.
- **Security**: `govulncheck`, OSV-Scanner with the license allowlist, `go-licenses`, and Trivy for secrets and configuration.
- **Build**: the release binaries for both architectures with GoReleaser, built twice to prove them reproducible and checked to be exactly what a release publishes; and the scanner image with its acceptance run and Trivy scan.
- **End to end**: `docker compose up` from a clean checkout; browser tests in Chromium through the real Keycloak (`e2e/`), with axe accessibility checks and a fail on any CSP violation; a second start that must change nothing; `deploy/collector/install.sh` on the runner under real systemd, whose first run must deliver a scan, followed by its check, upgrade and uninstall; and a one-minute load smoke. The server image is scanned with Trivy.

Branch protection needs only **✅ All required checks**. A daily vulnerability watch opens an issue when a new advisory affects `main`, without turning `main` red. [CONTRIBUTING.md](CONTRIBUTING.md) lists every check, why it exists and the `make` target that runs it locally. `make ci` runs them all.

## Releases

A version tag (`vX.Y.Z`) runs `.github/workflows/release.yml`. It publishes:

- `server`, `worker`, `collector` and `quantumradar` (the admin tool) for Linux amd64 and arm64, built by GoReleaser (`.goreleaser.yaml`), with `collector-install.sh`;
- `SHA256SUMS`, which lists every file, and its Sigstore signature `SHA256SUMS.sigstore.json`;
- `quantumradar-sbom.cdx.json`, a CycloneDX SBOM of the Go modules and the console's packages;
- the images `ghcr.io/rockstarravo/quantumradar-server` and `ghcr.io/rockstarravo/quantumradar-scanner`, for amd64 and arm64 under one tag, each signed with Sigstore.

Every binary and image also has attested build provenance and an SBOM. Signing uses the workflow's short-lived GitHub identity, so there is no key to keep or leak. To check a download:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Rockstarravo/quantumradar/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify collector-linux-amd64 --repo Rockstarravo/quantumradar
```

The binaries are reproducible. On the tagged commit, `make build` gives `server` and `worker` with the same SHA-256 as the release; `collector` and `quantumradar` embed their version, so for it run `.bin/goreleaser release --clean --skip=publish,sign` on a clean checkout of the tag, which reproduces every file in `SHA256SUMS`. `make reproducible` builds the current commit twice in different folders and compares. The images are not bit-for-bit reproducible, because they take Debian's security updates when they are built; their provenance records how each was made.


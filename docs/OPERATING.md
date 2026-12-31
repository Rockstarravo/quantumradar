# Operating QuantumRadar

Run repository commands from the checkout root. Replace example names, paths and version tags with your own.

## Quickstart

With Docker and Compose v2, one command starts QuantumRadar itself: PostgreSQL, the server with the console, an embedded worker and Keycloak.

```sh
docker compose up -d && docker compose logs -f welcome
```

The `welcome` step prints the console's address, `https://localhost:10443`, and the first password of the `admin` user. Keycloak asks for a new password at the first sign-in. No host is registered yet: add one in the console (Fleet, Add a host) and install its collector, as in production. `docker compose down` stops it and keeps everything: hosts, findings, and the administrator's own password. `docker compose down -v` removes everything, data and sign-in included. A quickstart started before Keycloak had a volume of its own (2026-12-30) loses its sign-in one last time, when it is next stopped or updated: afterwards the first password, printed by `welcome`, works again until the next first sign-in.

### Preflight check

To check the whole path on this machine before adding real hosts, start the quickstart with the `preflight-check` profile:

```sh
docker compose --profile preflight-check up -d
```

It adds one host, `preflight-test-host`, in a container of its own, by the same steps an operator follows: the host and its scope are registered, an enrollment is issued, and the host's collector enrolls with it, receives its own client certificate and connects to the server with it. It checks in every 15 minutes, as an installed collector's timer does, and scans that container's `/etc` about every 12 hours. Its findings appear in the console within a minute or two. A scan of `/etc` usually ends Partial, and the console says why: `/etc` holds symbolic links, which are never followed.

The first start runs `server init`. It generates the following into a Docker volume:
- a development TLS root, `public/ca.pem`, and certificates for the server and Keycloak;
- the CA that issues collector certificates;
- the database password, the console's client secret and the admin's first password.

The roots' private keys are not kept. Each service gets only its own files, and every port listens on 127.0.0.1 only. Your browser warns about the development certificate until you trust `public/ca.pem`. Save it with `docker compose cp server:/config/public/ca.pem quantumradar-ca.pem`. The quickstart is for evaluation; for real use, see [Production](#production).

To skip the build, use a published image: `QR_IMAGE=ghcr.io/rockstarravo/quantumradar-server:vX.Y.Z docker compose up -d --no-build`. Each release also publishes `server`, `worker`, `collector` and `quantumradar` binaries for Linux amd64 and arm64, with a signed `SHA256SUMS` file; see [Releases](DEVELOPMENT.md#releases).

### Scan schedules

In Fleet, select **Add a host** or **Manage** and choose the scan frequency for each host scope. New scopes in the console default to 24 hours. The choices of 1, 6, 12, 24 and 168 hours (weekly) give freshness limits of 2, 8, 15, 30 and 210 hours respectively. The grace period is 25% rounded up to whole hours. A scope revision starts with an immediate scan, then follows fixed intervals anchored at its creation or an optional daily time in UTC. A late collector catches up once. A complete or partial scan counts for the schedule, so the next one waits for its normal time. A failed scan does not count: the host is scanned again at the collector's next check-in.

**Scan now** queues a request for an assigned collector. The collector checks for due work on its existing timer (15 minutes by default). Offline hosts wait until they reconnect. Requests coalesce until a complete or partial full scan is sealed. An extra scan preserves fixed slots. Existing legacy scopes retain their rolling schedule until you select a frequency. Keep the check-in interval shorter than the scan interval.

Operators can include `scanHours` and optional `dailyUTC` (HH:MM for 24 hours) with the corresponding `freshnessHours` in a scope revision. Omitting the interval uses legacy timing. To queue an existing plan, send an empty POST to `/v1/assets/{assetId}/scopes/{scopeId}/scan`. HTTP 202 acknowledges queuing only. The usual collector assignments and local policy still apply.

### What a scan covers

A new host starts with the usual places for crypto and all five detectors:

| Folder name | Folder |
| --- | --- |
| `etc`, `local-etc`, `local-nginx`, `local-certificates` | `/etc`, `/usr/local/etc`, `/usr/local/nginx/conf`, `/usr/local/share/ca-certificates` |
| `opt`, `srv` | `/opt`, `/srv` |
| `dpkg` | `/var/lib/dpkg` |
| `programs`, `system-programs`, `local-programs` | `/usr/bin`, `/usr/sbin`, `/usr/local/bin` |
| `libraries-amd64`, `libraries-arm64` | `/usr/lib/x86_64-linux-gnu`, `/usr/lib/aarch64-linux-gnu` |

"Only /etc" is the other ready choice in the console, and you can type folders of your own. One of the usual places that a host does not have is left out, and one that is a link into another selected folder is read there, once. A folder you type yourself has to exist. A usual place that links to somewhere outside the selected folders cannot be opened, so the check says `FAIL`: install with your own list instead. Hosts added earlier keep their folders. To widen one, run the installer again without `--selector`, then change its folder names in Fleet.

Files are read by their type only: `.crt`, `.cer`, `.pem` and `.der` for certificates; `.pub`, and PEM files that start with a `PUBLIC KEY` header, for public keys; `nginx.conf`, `ssh_config`, `sshd_config` and `openssl.cnf` for settings; the dpkg database; and ELF files for programs and libraries. A certificate under another name is not found.

Each scan's page says what it covered and skipped: how far it got in each folder, the file types it read, what it skipped and why, how many files it left alone because of their type, and what it did not look for. A scan is **Complete** only when nothing it was asked to read was skipped. Most default scans end **Partial**, because system folders hold symbolic links, which are never followed. A partial scan's findings count; it never marks a finding as removed.

One scan reads at most 200,000 entries, 32 levels and 1 GiB in each folder, runs for at most 5 minutes and reports at most 10,000 results. The page names the limit that stopped it. A scan cut off because the service was stopped or the host restarted is not kept, so it never makes a scope wait for its next slot: the next run scans again. A scan from before 2026-12-30, or from an older collector, has no such note, and its page says so.

### Add a host

The quickest way is the console: Fleet → "Add a host". Its last step shows a command to paste on the host, already filled in with the server's address, its CA certificate, the release and the host's folders. It also issues an enrollment and waits, live, until the collector enrolls; the server then assigns that collector to the host. The command downloads `collector-install.sh` and checks it against the release's `SHA256SUMS` before running it. The installer then asks for the enrollment authorization at the terminal, without showing it, so it never appears on a command line, on screen or in the shell history. The console clears the authorization from the page once you copy it, or after 60 seconds.

Without the console, register the host and its scope with `server admin` and issue an enrollment. Then, on the host, as root:

```sh
sudo sh deploy/collector/install.sh --server SERVER-HOST --ca quantumradar-ca.pem --authorization-file authorization.txt \
  --version vX.Y.Z
```

This allows the usual places above; the scope has to name the same folders. For others, add `--selector NAME=FOLDER` for each, such as `--selector etc=/etc`.

`--ask-authorization` instead of `--authorization-file` asks for it at the terminal. Either way it is only needed the first time: a host that is already enrolled is not asked again.

`deploy/collector/install.sh` does the following:
- downloads that release's collector and checks it against the release's `SHA256SUMS`, or installs a binary you give with `--binary FILE --sha256 HEX`;
- creates the `quantumradar-collector` system user and its private state directory;
- writes `/etc/quantumradar/policy.json` from the `--selector handle=root` options, or from its own list of the usual places without them;
- enrolls once, reading the authorization from its file or the terminal, never from the command line;
- installs a hardened systemd service with a timer that runs `managed-run` every 15 minutes (`--interval`);
- checks the result before starting the timer, and exits non-zero if the check finds a problem.

The same script looks after the collector afterwards:

| Command | What it does |
| --- | --- |
| `sudo sh deploy/collector/install.sh --check` | Tests the installed collector without scanning or changing its settings: its enrollment and certificate, the CA, `policy.json` and each folder, and that the server answers it. It also tests each assigned scope against the policy, says how many scans wait to be sent or were removed unsent, and sends the server a heartbeat so the console shows the same. Each line starts with `ok`, `warn` or `FAIL` and says what to do. Exit status 0 means ready to scan (warnings allowed), 1 means problems to fix, and 3 means the server refused this collector. |
| `sudo sh deploy/collector/install.sh --upgrade --version vX.Y.Z` | Replaces the binary, checked against the release's `SHA256SUMS` (or `--binary FILE --sha256 HEX`), keeps the enrollment, settings and spool, then runs the check. |
| `sudo sh deploy/collector/install.sh --uninstall` | Stops and removes the service, timer, binary and `/etc/quantumradar`. The enrollment and spool stay in `/var/lib/quantumradar`, so installing again needs no new enrollment. |
| `sudo sh deploy/collector/install.sh --uninstall --purge` | Also deletes the enrollment, the spool and the `quantumradar-collector` account. Revoke the collector in the console (Collectors) too, so its certificate is no longer accepted. |

These modes keep the installed settings and refuse options that would change them.

To check a server, run `quantumradar doctor` with the flags `server serve` is given (in the quickstart, simply `docker compose exec server quantumradar doctor`). It starts nothing and changes nothing. It checks:
- the issuer, TLS and client CA files, and when each expires;
- whether collectors' certificates will verify;
- the database and its schema version;
- whether the worker is keeping up, and any scans whose findings could not be updated;
- collectors that have not been heard from in a day;
- Keycloak's key set.

Each line starts with `ok`, `warn` or `FAIL`, and the command exits 1 if any check failed.

The installer's check opens each folder the way a scan does, under the service's own systemd restrictions, so a folder a scan could not open reads `FAIL`. Where systemd is not running it says that it checked without them. A scan that could not open a folder fails and names that folder, never its path, in the journal and on the scan's page.

`--upgrade` replaces the binary only and keeps the old service file. A collector installed before 2026-12-30 has a service file that stops every scan from opening its folders: run the installer again on that host, as for a new one. Its enrollment is kept.

By default the collector cannot read files that only root can read; it skips them and reports the scan as partial. `--read-all` gives it `CAP_DAC_READ_SEARCH` instead. For a quickstart reached from another machine, set `QR_EXTRA_HOSTS="name-or-address ..."` on the first `docker compose up` to add those names to the server's certificate, and publish the ports beyond 127.0.0.1.

## Production

In production, QuantumRadar runs the server with its embedded worker from the signed release image with Docker Compose. You bring:
- a DNS name for the server, with a TLS certificate, its key and the CA that signed it;
- PostgreSQL 16, and a file holding its URL;
- a Keycloak realm made from `deploy/keycloak/quantumradar-realm.json`, and the `quantumradar-web` client's secret in a file.

Download `quantumradar` for your machine from the release and check it, as in [Releases](DEVELOPMENT.md#releases). Then run, as the user who will run the service:

```sh
quantumradar setup -dir quantumradar
```

Setup creates a collector root valid for 3,650 days and an issuing CA valid for 1,825 days. To use your own CA, add all three flags to the setup command, for example `-issuer-chain issuer.pem -issuer-key issuer.key -collector-root root.pem`. The chain starts with the issuing intermediate and omits the root. Partial sets fail before setup writes anything.

Move the generated `collector-root.key` out of the installation folder to offline storage. Only `server/` is mounted into the container. Back up the root key and `server/client-ca.pem` separately from the encrypted backup of the installation, including `server/issuer.pem` and `server/issuer.key`. The root key signs replacement issuers. If you lose it, plan a new trust chain before the issuer expires. Losing the issuer key blocks enrollment and renewal until you replace it. Losing both keys requires a new CA and re-enrolling collectors. For a supplied CA, keep the root key with your PKI administrator.

Setup asks for the remaining inputs, one at a time, and checks each answer before the next question:
- the certificate covers the name, is current and chains to the CA;
- the key matches the certificate;
- the collector issuer chains to the root;
- the database URL does not point at the container itself;
- Keycloak's discovery document names exactly that realm.

A wrong answer is explained and asked again. Every answer can also be a flag; `quantumradar setup -h` lists them, and `-no-input` never asks. Setup then writes the folder, which must be new or empty, so that only you can read it. It holds `compose.yaml`, `.env`, and the server's files in `server/` and, for a generated CA, `collector-root.key`. It checks that folder with `quantumradar doctor` and prints the last steps:

```sh
cd quantumradar
docker compose up -d
docker compose exec server quantumradar doctor
```

In Keycloak, add `https://NAME:10443/auth/callback` to the `quantumradar-web` client's redirect URIs. Then sign in at `https://NAME:10443/`. A database or Keycloak on the same machine is reachable from the containers as `host.docker.internal`.

The server runs as the user who ran setup, read-only, with no Linux capabilities. The Compose project is `quantumradar-production`, so it never mixes with the quickstart. Upgrade the server before its collectors: an older server refuses the scan note a newer collector sends. To upgrade:
1. Set `QR_VERSION` in `.env`.
2. Run `docker compose pull && docker compose up -d`.

When upgrading an older installation, replace the Compose file with [the current production file](../deploy/production/compose.yaml) and retire the old worker service and its private database URL copy. Existing CA files still work. The server applies migrations at startup. Sessions for the retired export role are revoked. Assign a supported role explicitly in Keycloak for users who still need access.

### Separate workers

The default server processes scans and refreshes priorities. To scale out, run the same release's `worker` binary on another machine with a private copy of `server/database-url` accessible only to the service account. Set `QR_DATABASE_URL_FILE` to its absolute path and run `worker`. Use a database address reachable from that machine. The worker needs no CA keys. Add `-worker=false` to the server's `serve` arguments if all processing should run separately. System health and doctor check the shared queue in either mode.

### Image verification

To check the image before you run it:

```sh
cosign verify ghcr.io/rockstarravo/quantumradar-server:vX.Y.Z \
  --certificate-identity "https://github.com/Rockstarravo/quantumradar/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`scripts/ci/production-check.sh` installs this way end to end in CI: setup with both generated and supplied CAs, `docker compose up`, then doctor inside the server.

## How priority is decided

Each finding gets one priority: **High**, **Medium**, **Low** or **Unknown**. There is no numeric score. The rules (`internal/knowledge`, sources in [docs/RULE_SOURCES.md](RULE_SOURCES.md)) say whether a use is vulnerable to a quantum computer and whether it is weak today. The assessment (`internal/assessment`) then ranks it, using what you say about the host.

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

**Through the API**: `PUT /v1/assets/{assetId}/context` (operator) records what you say about a host; each change sends the next revision number. `GET /v1/findings?sort=priority` lists High first, `priority=high` (or `medium`, `low`, `unknown`, `pending`) filters, and `GET /v1/findings/summary` counts current findings by priority. See [docs/api/openapi.yaml](api/openapi.yaml).

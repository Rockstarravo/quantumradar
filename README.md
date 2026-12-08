# quantumradar
An open-source, vendor-agnostic platform for cryptographic discovery, inventory, quantum vulnerability assessment, and post-quantum readiness.

## Standalone Linux collector (M1 development)

Build with Go 1.26 or newer, then run against a directory you are authorized to inspect.

```sh
go build -o collector ./cmd/collector
./collector -root /absolute/authorized/directory -exclude relative/private-dir
```

The current implementation reports X.509 certificates, public keys, a literal subset of OpenSSL, OpenSSH and nginx crypto settings, allowlisted installed dpkg package names, and allowlisted ELF64 linked library names as JSON. Repeat the optional `-exclude` flag for each root-relative file or directory to omit. Certificate and public key candidate files use `.crt`, `.cer`, `.pem`, `.der`, or `.pub`. OpenSSH single-line keys use `.pub`. Public PEM files use a `PUBLIC KEY` header, and certificate-only PEM bundles use `CERTIFICATE` blocks. Scanning requires Linux with `openat2` and procfs. Run it with least privilege. Linked ELF names describe declared dependencies. Add the optional repeatable `-pid` flag for explicitly authorized process-map inspection. It reads only Linux process maps and reports allowlisted mapped libraries as loaded evidence. Only opaque scan-local locators and aggregate process coverage appear in the report.

The report contains a scope-local traversal summary and opaque locators that change between separate scans. The process returns 0 for a complete scan of the implemented detectors, 1 for a partial or failed scan, and 2 for invalid arguments. See the engineering status for the rest of M1.

All standalone detector parsers use restricted subprocesses and require Linux seccomp support. A candidate that cannot be processed in the restricted worker is counted as an omission.

## Inventory server (M3 development)

`cmd/server` runs the collector protocol against PostgreSQL 16. It applies migrations at startup.

```sh
go build -o server ./cmd/server
export QR_DATABASE_URL=postgres://...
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

### Operator API (Keycloak)

The operator listener starts when the OIDC flags are given. It serves `GET /v1/findings`, `GET /v1/coverage` and `GET /v1/scans/{scanId}` to callers with a Keycloak access token whose realm roles include `quantumradar-viewer` or a higher role:

```sh
./server serve ... \
  -oidc-issuer https://localhost:8843/realms/quantumradar \
  -oidc-audience quantumradar-api \
  -oidc-jwks-url https://localhost:8843/realms/quantumradar/protocol/openid-connect/certs \
  -oidc-ca keycloak-ca.pem   # only if Keycloak uses a private CA; listens on :10443
```

With `quantumradar-operator`, callers can also manage the fleet: `PUT /v1/assets/{id}`, `PUT /v1/assets/{id}/scopes/{scopeId}`, `POST` and `DELETE` on `/v1/assets/{id}/enrollments`, `PUT /v1/collectors/{id}/status`, `PUT` and `DELETE` on `/v1/collectors/{id}/assignments/{assetId}`, and `GET /v1/collectors`. `quantumradar-administrator` adds `GET /v1/audit`. Every write is audited under the caller's identity and request ID, including denied and failed attempts. Asset names, selector handles and detectors are tokens of up to 96 characters from `A-Z a-z 0-9 _ . : -`; the `admin` commands follow the same rule.

Browser login for the coming UI is enabled with three more flags. Keycloak generates the `quantumradar-web` client secret; save it in a file only the server's user can read:

```sh
./server serve ... \
  -oidc-client-id quantumradar-web \
  -oidc-client-secret-file web-client.secret \
  -public-origin https://localhost:10443   # the operator listener as browsers reach it
```

`GET /auth/login` signs in through Keycloak and sets an HttpOnly session cookie (30 minutes idle, 8 hours at most). Writes made with the cookie must send the `__Host-qr_csrf` cookie's value in `X-CSRF-Token`, from the same origin. `POST /auth/logout` ends the session and `GET /auth/session` reports who is signed in.

For development, `docker compose --profile identity up keycloak` runs Keycloak 26.8.2 with the realm in `deploy/keycloak/quantumradar-realm.json`. The comments in `compose.yaml` list the git-ignored TLS and admin-password files it needs first. The realm defines the four roles (`quantumradar-viewer`, `-analyst`, `-operator`, `-administrator`). It also defines a PKCE login client (`quantumradar-cli`), the server's browser-login client (`quantumradar-web`) and a service-account client (`quantumradar-automation`). Both add the `quantumradar-api` audience. The realm file creates no users and stores no client secrets.

`issuer.pem` holds the collector-issuing intermediate certificate, plus any further intermediates. Never include the root. `root.pem` is the trust root used to verify collector certificates. Enrollment listens on `:8443` with server TLS only. All other collector routes listen on `:9443` and require mutual TLS. A collector renews with `POST /v1/collector/certificate` and a CSR for a new key once half its certificate's lifetime has passed. Every listener answers `429` with `Retry-After` when a budget is spent: per source address on enrollment and before operator token checks, per certificate for collectors, and per token subject for operators. Database integration tests need `QR_TEST_DATABASE_URL`, a server URL whose role may create databases. See the engineering status for what M3 still lacks.

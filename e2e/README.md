# Browser tests

Playwright drives the console in Chromium against a running quickstart with its preflight check: the real server, worker and Keycloak, and the test host the `preflight-check` profile adds, enrolled like any host. Each test also
fails on a Content-Security-Policy violation or an error in the page.

- **Sign-in** (`tests/sign-in.setup.ts`): the first administrator signs in with the generated password and sets a new one, as Keycloak requires.
- **Console** (`tests/console.spec.ts`), on a desktop in light mode, then again in dark mode with reduced motion:
  - the test host's findings arrive and open in a drawer that takes and returns focus, and its scan is listed by name;
  - every page meets WCAG 2.2 A and AA as far as axe can check;
  - the Add a host wizard adds a host and issues an enrollment, which the test then revokes;
  - signing in from a deep link returns to the same page.
- **Host details** (`tests/host-details.spec.ts`), in both modes: two browsers with separate sessions edit the same host. The second save
  is refused and shows the saved values beside its draft; nothing more is sent until that operator reloads, and the next save is then the
  next revision.
- **Collector health** (`tests/collector-health.spec.ts`), in light mode only: a real collector runs on this machine against the quickstart,
  through a relay in front of the collector listener that the test stops and starts. With the listener down its scan waits and the console
  shows Behind; once delivered, Healthy; suspended, Refused, until Reactivate after a confirmation; and when a waiting scan expires, Scans
  dropped, which System health also warns about. It saves a screenshot of each state to `QR_E2E_SHOTS`. Late and Offline need 30 minutes or a
  day of silence, so unit and integration tests cover them.
- **Golden answers** (`tests/golden.spec.ts`), in light mode only: a commit of `internal/golden/testdata/repo` is scanned by the offline
  scanner image (no network, read-only, only the scope's source key), uploaded with `collector source-upload`, and ranked by the worker. Each
  fixture case in `internal/golden/manifest.json` must then come back through the console's API with its reviewed rule, exposure, priority,
  purposes, key size, advice and missing and assumed facts, and the drawer must show the same rule, priority and key size. The engine,
  detector and server pipeline check the same answers in Go tests.
- **Design system** (`tests/ui.spec.ts`), in both modes at 1440 x 900: the component gallery, the drawers, the wizard and the user menu meet WCAG 2.2 A and AA as far
  as axe can check, Tab reaches every section, and every control on every page, with a focus that can be seen, and every page, the drawers and the gallery are saved as screenshots for
  review. A page that shows an enrollment authorization or an install command is never captured.

- **After a stop** (`tests/after-stop.check.ts`), a run of its own with `QR_E2E_AFTER_STOP=1`: once the quickstart was stopped without `-v`
  and started again, the password from the first sign-in still works and the generated one is refused. It needs the same `QR_E2E_STATE` and
  `QR_E2E_ADMIN_PASSWORD_FILE` as the run before the stop.

## Run them

Start a fresh quickstart with its preflight check from the repository root, then point the tests at its CA and the admin's first password:

```sh
docker compose --profile preflight-check up -d
docker compose cp server:/config/public/ca.pem /tmp/qr-ca.pem
docker compose cp server:/usr/local/bin/collector /tmp/qr-collector
docker compose --profile source build scanner
(umask 077; docker compose exec -T server cat /config/server/admin-initial-password > /tmp/qr-admin)
npm ci --ignore-scripts --prefix web && npm run gallery:build --prefix web
cd e2e && npm ci --ignore-scripts && npx playwright install chromium
QR_E2E_CA=/tmp/qr-ca.pem QR_E2E_ADMIN_PASSWORD_FILE=/tmp/qr-admin QR_E2E_COLLECTOR=/tmp/qr-collector \
  QR_E2E_SCANNER_IMAGE=quantumradar-scanner:local npx playwright test
```

| Variable                     | Meaning                                                                                                  |
| ---------------------------- | -------------------------------------------------------------------------------------------------------- |
| `QR_E2E_CA`                  | The quickstart's development root. Required.                                                             |
| `QR_E2E_ADMIN_PASSWORD_FILE` | The admin's generated first password. Required.                                                          |
| `QR_E2E_STATE`               | A private folder for the new password, the signed-in state and results. Default `test-results/.state`.   |
| `QR_E2E_COLLECTOR`           | The collector binary for the collector-health and golden tests, from the server image. Required (Linux). |
| `QR_E2E_SCANNER_IMAGE`       | The offline scanner image for the collector-health and golden tests. Required.                           |
| `QR_E2E_AFTER_STOP`          | Set to 1 to run only the check after a stop and a new start.                                             |
| `QR_E2E_SHOTS`               | Where that test saves a screenshot of each state. Default `QR_E2E_STATE/shots`.                          |
| `QR_E2E_GALLERY`             | The built component gallery. Default `../web/dist-gallery`.                                              |
| `QR_E2E_SCREENS`             | Where the screenshots of every page go. Default `QR_E2E_STATE/screens`.                                  |
| `QR_E2E_URL`                 | The console. Default `https://localhost:10443`.                                                          |
| `QR_E2E_KEYCLOAK_URL`        | Keycloak. Default `https://localhost:8843`.                                                              |
| `QR_E2E_ENROLL_URL`          | The enrollment listener. Default `https://localhost:8443`.                                               |
| `QR_E2E_COLLECTOR_URL`       | The collector listener the relay forwards to. Default `https://localhost:9443`.                          |

The first run changes the admin's password and keeps the new one in `QR_E2E_STATE`, so a second run against the same quickstart signs in
with it. To start over, run `docker compose down -v` and remove that folder.

## Security

- **Certificates are verified.** Node checks each server's certificate against `QR_E2E_CA`, and Chromium is then told to accept only those
  verified keys. Nothing is added to a system trust store.
- **Secrets stay private.** The new password and the browser state are written with owner-only permissions. Traces, videos and
  automatic screenshots are off; the tests save only pages that hold no secret. A failure's page snapshot can show an enrollment authorization, so results go to `QR_E2E_STATE` and CI never uploads them.
- **Not shipped.** This folder is test tooling and is never shipped. `@axe-core/playwright` and `axe-core` are MPL-2.0, which is outside the
  allowlist for shipped code. OSV-Scanner checks this lockfile for vulnerabilities with the other tools (`scripts/ci/osv.sh --tools`).

<!-- Title: Conventional Commits, e.g. "feat(console): findings search". CI checks it. -->

## What

<!-- The change, in a few lines. One slice per pull request. -->

## Why

<!-- The problem it solves, or the plan item it delivers. -->

## How it was verified

<!-- Commands run and their results. Never claim a result that was not observed. -->

- [ ] `make lint`
- [ ] `make test` (with `QR_TEST_DATABASE_URL`) and `make cover`
- [ ] `make web` (if the console changed)

## Checklist

- [ ] Decisions and blockers are recorded in `docs/STATUS.md`.
- [ ] No secrets, tokens or private keys in the diff, the tests or the logs.
- [ ] New dependencies pass the license allowlist and have no known vulnerability.
- [ ] Docs and the OpenAPI description match the change (if the API or behaviour changed).

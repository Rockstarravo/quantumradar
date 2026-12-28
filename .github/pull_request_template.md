<!-- Title: Conventional Commits, e.g. "feat(console): findings search". CI checks it. -->

## What

<!-- The change, in a few lines. A pull request covers a whole feature or a related group of fixes. Split it only when a part needs separate testing or review. Run the checks locally and push when it is ready, so CI runs once. -->

## Why

<!-- The problem it solves, or the plan item it delivers. -->

## How it was verified

<!-- Commands run and their results. Never claim a result that was not observed. -->

- [ ] `make lint`
- [ ] `make test` (with `QR_TEST_DATABASE_URL`) and `make cover`
- [ ] `make web` (if the console changed)

## Checklist

- [ ] Owner decisions are in `docs/DECISIONS.md`; build notes and blockers are in `docs/STATUS.md`.
- [ ] No secrets, tokens or private keys in the diff, the tests or the logs.
- [ ] New dependencies pass the license allowlist and have no known vulnerability.
- [ ] `make notices` was run if a shipped dependency, font, icon or base image changed.
- [ ] Docs and the OpenAPI description match the change (if the API or behaviour changed).

## If the console's look changed

<!-- Delete this section if not. The standard: docs/design/README.md -->

- [ ] Before and after screenshots of each changed page, light and dark, are above.
- [ ] Only design tokens, layout primitives and components from `web/src/ui` are used.
- [ ] Every state is covered: loading, empty, error, hover, focus and disabled.
- [ ] Everything works with the keyboard alone, and the focus can be seen.
- [ ] The lint baselines did not grow.
- [ ] A changed token has a line in `web/src/ui/tokens/CHANGELOG.md`.

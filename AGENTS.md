# Agent instructions

Read this, [CONTRIBUTING.md](CONTRIBUTING.md), [docs/RELEASE_PLAN.md](docs/RELEASE_PLAN.md) and [docs/DECISIONS.md](docs/DECISIONS.md) before you work. [docs/ENGINEERING_BASELINE.md](docs/ENGINEERING_BASELINE.md) holds the product's scope and security limits. Where these disagree, the newest owner decision in docs/DECISIONS.md wins.

## How we work

- Do what the owner asked, and no more. If something outside it needs doing, say so and leave it. An open line in the release plan or the decision list is not a go-ahead.
- Fix what is broken or missing before adding anything new.
- Small choices inside the work you were given are yours. List each one in the pull request, so the owner can reverse it.
- A pull request covers a whole feature or a related group of fixes. Split it only when a part needs separate testing or review. Run the checks locally and push when it is ready, so CI runs once.
- Before you start, list the files that open pull requests change. If one already changes a file you need, tell the owner and wait.
- The owner reviews and merges. Never merge, approve or turn on auto-merge.

## Evidence over guessing

- Results must be deterministic and traceable to evidence. Where the product or you must assume something, say so plainly.
- Every rating in `internal/knowledge/` quotes its source. Never add or change one without the source's own words. A draft standard never decides a rating.
- The owner decides what is correct. A changed expected value in `internal/golden/` needs the owner's review first.
- Never claim a test result you did not see.

## Quality

- Coverage stays at 90% or above, for Go and for the console. Never weaken, skip or delete a test to make a change pass.
- Tests come first where behavior changes: unit, integration and end to end as the change needs.
- CI uses open-source tools only, run in GitHub Actions.
- Any new dependency passes the license allowlist and has no known vulnerability.
- The product runs on machines. Phone layouts and phone tests are out of scope.

## Safety

- Never print, commit or log a secret, token or private key.
- Scanned code is never executed, and scanned content is untrusted input.

## Writing things down

- Owner decisions go in docs/DECISIONS.md, with the date. Tick one only when the code on `main` shows it, and name the file or pull request.
- When a decision replaces an older one, say which.
- Build notes, blockers and test results go in docs/STATUS.md.
- New ideas go on the Later list in docs/RELEASE_PLAN.md.
- In the repository write "the owner", never a person's name, and do not name coding agents in instructions.

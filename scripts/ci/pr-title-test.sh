#!/bin/sh
# Tests scripts/ci/pr-title.sh: the form for everyone, the 100-character
# limit for everyone but Dependabot.
# usage: scripts/ci/pr-title-test.sh
set -eu
here=$(dirname "$0")
failures=0
long="build(deps): bump the go group across 6 directories with 12 updates to the latest compatible releases"
check() { # want title author
  if sh "$here/pr-title.sh" "$2" "$3" >/dev/null 2>&1; then got=pass; else got=fail; fi
  if [ "$got" != "$1" ]; then
    echo "FAIL: want $1, got $got: author '$3', title '$2'" >&2
    failures=$((failures + 1))
  fi
}
[ "$(printf '%s' "$long" | wc -c)" -gt 100 ] || { echo "FAIL: the long title is not over 100 characters" >&2; exit 1; }
check pass "fix(console): show names" ""
check pass "fix(console): show names" "someone"
check pass "build(deps): bump x" "dependabot[bot]"
check pass "$long" "dependabot[bot]"
check fail "$long" "someone"
check fail "$long" ""
check fail "$long" "dependabot"
check fail "$long" "Dependabot[bot]"
check fail "Bump the go group across 6 directories" "dependabot[bot]"
check fail "build(deps):bump x" "dependabot[bot]"
check fail "build(deps): bump x
second line" "dependabot[bot]"
check fail "" "dependabot[bot]"
check fail "Add things" "someone"
if [ "$failures" -gt 0 ]; then
  echo "$failures pr-title check(s) failed." >&2
  exit 1
fi
echo "pr-title.sh: all checks pass."

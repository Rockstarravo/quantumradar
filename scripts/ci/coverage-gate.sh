#!/usr/bin/env bash
# Applies the Go coverage rules to a merged profile from
#   go test -covermode=atomic -coverpkg=./... -coverprofile=PROFILE ./...
# using tools/covergate (rules and exclusions are documented there):
# shipped code at least .github/coverage-floor, every shipped package at
# least 85%, the packages new in milestone 4 at least 95%, and, given a
# zero-context diff of the change, its changed lines at least 90%.
# Raise the floor whenever coverage rises; never lower it to make a change
# pass.
#
# usage: coverage-gate.sh PROFILE [DIFF]
# COVERAGE_OUT, when set, receives total.txt, changed.txt and packages.txt.
set -euo pipefail
profile="${1:?usage: coverage-gate.sh PROFILE [DIFF]}"
diff="${2:-}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
strict="internal/knowledge,internal/assessment"
args=(-profile "$(realpath "$profile")" -floor "$root/.github/coverage-floor" -strict "$strict")
if [ -n "$diff" ]; then args+=(-diff "$(realpath "$diff")"); fi
if [ -n "${COVERAGE_OUT:-}" ]; then args+=(-out "$COVERAGE_OUT"); fi
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then args+=(-summary "$GITHUB_STEP_SUMMARY"); fi
go run -C "$root/tools" ./covergate "${args[@]}"

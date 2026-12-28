#!/bin/sh
# OSV-Scanner over what ships: the Go module and the console's npm lockfile.
# Any known vulnerability fails, reachable or not, and so does a license
# outside the allowlist. With --tools it scans the pinned tool modules
# instead, for vulnerabilities only, since tools are not distributed: the Go
# tool modules, Semgrep, the browser tests (e2e/) and Stylelint.
# usage: scripts/ci/osv.sh [--tools | --tools-if-changed BASE HEAD] [BINDIR]
set -eu
mode=shipped
range=
case "${1:-}" in
  --tools) mode=tools; shift ;;
  --tools-if-changed) mode=tools; range="${2:?base required}...${3:?head required}"; shift 3 ;;
esac
bin=${1:-.bin}
if [ "$mode" = tools ]; then
  # One list drives both the pull request diff and the scanner's -L flags.
  set -- tools/go.mod tools/osv/go.mod tools/lint/go.mod tools/gitleaks/go.mod tools/goreleaser/go.mod \
    tools/semgrep/requirements.txt e2e/package-lock.json tools/ui-lint/package-lock.json
  if [ -n "$range" ]; then
    if git diff --quiet "$range" -- scripts/ci/osv.sh "$@"; then
      echo "No pinned tool inputs changed."
      exit 0
    else
      status=$?
      [ "$status" = 1 ] || exit "$status"
    fi
  fi
  # Replace each original argument with its lockfile option.
  for path do
    shift
    set -- "$@" -L "$path"
  done
fi
out=$(mktemp)
trap 'rm -f "$out"' EXIT
set +e
if [ "$mode" = tools ]; then
  "$bin/osv-scanner" scan source --no-call-analysis=go "$@" \
    --format markdown --output-file "$out"
else
  "$bin/osv-scanner" scan source --no-call-analysis=go -L go.mod -L web/package-lock.json \
    --licenses=MIT,Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC \
    --format markdown --output-file "$out"
fi
status=$?
set -e
cat "$out"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo "### OSV-Scanner ($mode)"; cat "$out"; } >> "$GITHUB_STEP_SUMMARY"
fi
exit "$status"

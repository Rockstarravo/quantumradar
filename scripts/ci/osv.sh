#!/bin/sh
# OSV-Scanner over what ships: the Go module and the console's npm lockfile.
# Any known vulnerability fails, reachable or not, and so does a license
# outside the allowlist. With --tools it scans the pinned tool modules
# instead, for vulnerabilities only, since tools are not distributed: the Go
# tool modules, Semgrep, the browser tests (e2e/) and Stylelint.
# usage: scripts/ci/osv.sh [--tools] [BINDIR]
set -eu
mode=shipped
if [ "${1:-}" = --tools ]; then mode=tools; shift; fi
bin=${1:-.bin}
out=$(mktemp)
trap 'rm -f "$out"' EXIT
set +e
if [ "$mode" = tools ]; then
  "$bin/osv-scanner" scan source --no-call-analysis=go -L tools/go.mod -L tools/osv/go.mod -L tools/lint/go.mod -L tools/gitleaks/go.mod -L tools/goreleaser/go.mod \
    -L tools/semgrep/requirements.txt -L e2e/package-lock.json -L tools/ui-lint/package-lock.json \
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

#!/bin/sh
# Fails if a Go dependency of the shipped module has a license outside the
# allowlist, and writes the license table to $GITHUB_STEP_SUMMARY when set.
# usage: scripts/ci/licenses.sh [BINDIR]   (default .bin, from `make tools`)
set -eu
bin=${1:-.bin}
allowed=MIT,Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC
GOROOT=$(go env GOROOT)
export GOROOT
"$bin/go-licenses" check --allowed_licenses="$allowed" ./...
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo '### Go dependency licenses'
    echo
    echo '| Package | License |'
    echo '| --- | --- |'
    "$bin/go-licenses" report ./... 2>/dev/null | awk -F, '{ printf "| %s | %s |\n", $1, $3 }'
  } >> "$GITHUB_STEP_SUMMARY"
fi

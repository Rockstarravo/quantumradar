#!/bin/sh
# Writes THIRD_PARTY_NOTICES.txt: the name, version and full license of
# everything the binaries and the console are built from. go-licenses names
# the Go packages the shipped binaries really contain; notices-web.mjs adds
# the console's packages, icons and fonts. Run npm ci in web/ first.
# With --check it writes nothing and fails if the committed file is stale.
# usage: scripts/ci/notices.sh [--check] [BINDIR]   (default .bin)
set -eu
check=
if [ "${1:-}" = --check ]; then check=--check; shift; fi
bin=${1:-.bin}
GOROOT=$(go env GOROOT)
export GOROOT
go_packages=$(mktemp)
log=$(mktemp)
trap 'rm -f "$go_packages" "$log"' EXIT
# The images and the released collector are Linux binaries for both.
for arch in amd64 arm64; do
  if ! GOOS=linux GOARCH=$arch CGO_ENABLED=0 "$bin/go-licenses" report \
    ./cmd/scanner ./cmd/server ./cmd/worker ./cmd/collector ./cmd/quantumradar \
    --template scripts/ci/notices.tpl >> "$go_packages" 2> "$log"; then
    cat "$log" >&2
    exit 1
  fi
done
node scripts/ci/notices-web.mjs "$go_packages" "$GOROOT/LICENSE" $check

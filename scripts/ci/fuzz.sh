#!/usr/bin/env bash
# Runs every Go fuzz target in the module for a short while each, so new
# targets are picked up without editing CI. Inputs that fail are written
# under the package's testdata/fuzz/ by Go; commit them with the fix, and
# they run as ordinary tests from then on.
#
#   scripts/ci/fuzz.sh [SECONDS_PER_TARGET]   (default 20)
set -euo pipefail
per_target="${1:-20}s"
found=0
while IFS= read -r pkg; do
  dir="$(go list -f '{{.Dir}}' "$pkg")"
  # Fuzz targets are top-level functions named FuzzX taking *testing.F.
  # A package without targets is normal: grep finding nothing is not an error.
  targets="$({ grep -ho '^func Fuzz[A-Za-z0-9_]*(f \*testing\.F)' "$dir"/*_test.go 2>/dev/null || true; } | sed 's/^func \(Fuzz[A-Za-z0-9_]*\).*/\1/' | sort -u)"
  for target in $targets; do
    found=$((found + 1))
    echo "::group::$pkg $target ($per_target)"
    go test "$pkg" -run '^$' -fuzz "^${target}\$" -fuzztime "$per_target"
    echo "::endgroup::"
  done
done < <(go list ./...)
if [ "$found" -eq 0 ]; then
  echo "::error::no fuzz targets found"
  exit 1
fi
echo "ran $found fuzz targets for $per_target each"

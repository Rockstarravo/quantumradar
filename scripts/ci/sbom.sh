#!/bin/sh
# Writes a CycloneDX software bill of materials for what QuantumRadar ships:
# the Go modules in go.mod and the console's production npm packages (Trivy
# leaves development packages out). Uses the Trivy image pinned in
# stage-3-security.yml, or a local trivy when TRIVY is set; no update checks
# or telemetry.
# usage: scripts/ci/sbom.sh OUTPUT
set -eu
out=${1:?usage: sbom.sh OUTPUT}
image=$(sed -n 's/^  TRIVY_IMAGE: //p' .github/workflows/stage-3-security.yml)
flags="fs --quiet --skip-version-check --disable-telemetry --format cyclonedx --skip-dirs testdata --skip-dirs tools --skip-dirs .bin"
if [ -n "${TRIVY:-}" ]; then
  # shellcheck disable=SC2086 # flags are fixed words
  "$TRIVY" $flags --output "$out" .
else
  dir=$(cd "$(dirname "$out")" && pwd)
  # shellcheck disable=SC2086 # flags are fixed words
  docker run --rm -v "$PWD:/src:ro" -v "$dir:/out" "$image" $flags --output "/out/$(basename "$out")" /src
fi
# A bill with no Go or npm packages means the scan read nothing.
if ! grep -q '"pkg:golang/' "$out" || ! grep -q '"pkg:npm/' "$out"; then
  echo "::error::the SBOM lists no Go or npm packages"
  exit 1
fi
echo "wrote $out"

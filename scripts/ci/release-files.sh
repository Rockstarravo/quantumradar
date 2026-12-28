#!/bin/sh
# Gathers what a release publishes from GoReleaser's dist/ into
# dist/release/, then checks it: exactly the expected files, nothing else
# (so test tooling such as e2e/ or tools/ can never ship), each matching
# SHA256SUMS, and every binary a static Linux executable for its machine.
# With --signed, SHA256SUMS.sigstore.json must be there too.
# usage: scripts/ci/release-files.sh [--signed]   (after goreleaser release)
set -eu
signed=false
case "${1:-}" in
  --signed) signed=true ;;
  "") ;;
  *) echo "usage: release-files.sh [--signed]" >&2; exit 2 ;;
esac
dist=dist
out=$dist/release
rm -rf "$out"
mkdir -p "$out"

python3 -I - "$dist/artifacts.json" "$out" <<'PY'
import json, shutil, sys, os
artifacts, out = sys.argv[1], sys.argv[2]
for a in json.load(open(artifacts)):
    if a["type"] == "Binary" and "-linux-" in a["name"]:
        shutil.copy2(a["path"], os.path.join(out, a["name"]))
PY
cp LICENSE THIRD_PARTY_NOTICES.txt "$out/"
cp deploy/collector/install.sh "$out/collector-install.sh"
cp "$dist/SHA256SUMS" "$out/SHA256SUMS"
if [ "$signed" = true ]; then
  cp "$dist/SHA256SUMS.sigstore.json" "$out/"
fi

expected=$(
  printf '%s\n' SHA256SUMS LICENSE THIRD_PARTY_NOTICES.txt collector-install.sh
  if [ "$signed" = true ]; then echo SHA256SUMS.sigstore.json; fi
  for cmd in collector quantumradar server worker; do
    for arch in amd64 arm64; do printf '%s\n' "$cmd-linux-$arch"; done
  done
)
got=$(find "$out" -mindepth 1 -printf '%f\n' | sort | tr '\n' ' ')
want=$(printf '%s\n' "$expected" | sort | tr '\n' ' ')
if [ "$got" != "$want" ]; then
  echo "::error::the release would publish: $got; expected: $want"
  exit 1
fi
# SHA256SUMS lists every other file, and nothing more.
listed=$(awk '{ print $2 }' "$out/SHA256SUMS" | sort | tr '\n' ' ')
others=$(printf '%s\n' "$expected" | grep -v '^SHA256SUMS' | sort | tr '\n' ' ')
if [ "$listed" != "$others" ]; then
  echo "::error::SHA256SUMS lists: $listed; expected: $others"
  exit 1
fi
(cd "$out" && sha256sum --check --quiet SHA256SUMS)
for f in "$out"/*-linux-amd64 "$out"/*-linux-arm64; do
  case "$f" in *-amd64) machine=x86-64 ;; *) machine=aarch64 ;; esac
  info=$(file -b "$f")
  case "$info" in
    *"ELF 64-bit"*"$machine"*"statically linked"*) ;;
    *) echo "::error::$f is not a static $machine executable: $info"; exit 1 ;;
  esac
done
echo "release files: $want"

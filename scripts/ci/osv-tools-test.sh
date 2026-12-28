#!/usr/bin/env bash
# Ask a recording scanner for the actual -L arguments. Each should trigger
# the same scan on its own. No vulnerability service or credentials needed.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
scanner=$PWD/scripts/ci/osv.sh
cd "$tmp"
git init -q
git config user.name test
git config user.email test@example.invalid
cat >osv-scanner <<'SH'
#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = -L ]; then echo "$2" >> scanned; fi
  shift
done
SH
chmod +x osv-scanner
"$scanner" --tools "$tmp"
mv scanned inputs
test -s inputs
git commit -q --allow-empty -m base
while read -r path; do
  mkdir -p "$(dirname "$path")"
  echo change > "$path"
  git add "$path"
  git commit -qm "$path"
  "$scanner" --tools-if-changed HEAD^ HEAD "$tmp"
  cmp inputs scanned
  rm scanned
  echo "tools scan triggered by $path"
done < <(cat inputs; echo scripts/ci/osv.sh)
touch unrelated
git add unrelated
git commit -qm unrelated
"$scanner" --tools-if-changed HEAD^ HEAD "$tmp"
test ! -e scanned

#!/usr/bin/env bash
# Runs the collector installer up to the point where it wants a binary, to
# see how it treats folders. Stage 6 runs all of it, on a real systemd.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The installer wants root on Linux; these stand in for both. Nothing after
# the missing binary runs, so nothing is installed.
printf '#!/bin/sh\necho 0\n' > "$tmp/id"
printf '#!/bin/sh\necho Linux\n' > "$tmp/uname"
chmod +x "$tmp/id" "$tmp/uname"
touch "$tmp/ca.pem" "$tmp/authorization"
expect() { # words the installer must stop with, then its folder options
  local want=$1 got
  shift
  got=$(PATH="$tmp:$PATH" sh "${script:-deploy/collector/install.sh}" --server localhost --ca "$tmp/ca.pem" --authorization-file "$tmp/authorization" "$@" 2>&1 || true)
  if [[ "$got" != *"$want"* ]]; then
    echo "installer with '$*' said: $got; want: $want" >&2
    exit 1
  fi
}
accepted='give --binary FILE'
expect "$accepted" --selector "here=$tmp"
# A folder someone names must exist, and is never the whole host.
expect "selector root $tmp/missing is not a directory" --selector "here=$tmp" --selector "typo=$tmp/missing"
expect 'selector root / is the whole host' --selector all=/
expect 'is not a token' --selector "a/b=$tmp"
expect 'must be an absolute path' --selector here=etc
# Without one, the usual places are used, and one of them may be missing.
script=$tmp/install.sh
sed "s|^etc=/etc\$|etc=/etc\nmissing=$tmp/missing|" deploy/collector/install.sh > "$script"
grep -q "^missing=$tmp/missing\$" "$script"
expect "$accepted"
echo 'installer folder checks passed'

#!/bin/sh
# zizmor: security audit of the GitHub Actions workflows and actions. Installs
# the hash-pinned wheel from tools/zizmor/requirements.txt into a private
# virtual environment, then audits offline: no token, no network lookups.
# usage: scripts/ci/zizmor.sh [BINDIR]
set -eu
bin=${1:-.bin}
venv="$bin/zizmor-venv"
req=tools/zizmor/requirements.txt
if [ ! -x "$venv/bin/zizmor" ] || ! cmp -s "$req" "$venv/requirements.txt"; then
  rm -rf "$venv"
  python3 -m venv "$venv"
  "$venv/bin/pip" install --quiet --disable-pip-version-check \
    --require-hashes --only-binary=:all: --no-deps -r "$req"
  cp "$req" "$venv/requirements.txt"
fi
"$venv/bin/zizmor" --offline --no-progress .github

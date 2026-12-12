#!/bin/sh
# Semgrep with the project's own rules in tools/semgrep/rules: things this
# code base never does (see each rule's message). Installs the hash-pinned
# lock from tools/semgrep/requirements.txt into a private virtual
# environment, tests the rules against their examples, then scans. Offline:
# no registry rules, no metrics, no version check.
# usage: scripts/ci/semgrep.sh [BINDIR]
set -eu
bin=${1:-.bin}
venv="$bin/semgrep-venv"
req=tools/semgrep/requirements.txt
if [ ! -x "$venv/bin/semgrep" ] || ! cmp -s "$req" "$venv/requirements.txt"; then
  rm -rf "$venv"
  python3 -m venv "$venv"
  "$venv/bin/pip" install --quiet --disable-pip-version-check \
    --require-hashes --only-binary=:all: --no-deps -r "$req"
  cp "$req" "$venv/requirements.txt"
fi
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
semgrep="$venv/bin/semgrep"
# Each rule must still catch its examples and pass the good ones.
"$semgrep" --test --metrics=off tools/semgrep/rules
"$semgrep" scan --metrics=off --disable-version-check --error --quiet \
  --config tools/semgrep/rules \
  --exclude tools/semgrep/rules --exclude testdata --exclude web/dist \
  .

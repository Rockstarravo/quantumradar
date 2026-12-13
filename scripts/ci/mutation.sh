#!/usr/bin/env bash
# Mutation testing with Gremlins (pinned in tools/go.mod) on the packages
# whose tests decide what is trusted. Each package must kill at least 80% of
# the mutants its tests reach; survivors are listed in the run's summary and
# explained in docs/STATUS.md. Needs QR_TEST_DATABASE_URL for the packages
# whose tests use PostgreSQL.
# usage: scripts/ci/mutation.sh [BINDIR] [PACKAGE...]
set -euo pipefail
bin="${1:-.bin}"
shift || true
packages=("$@")
if [ ${#packages[@]} -eq 0 ]; then
  packages=(internal/inventory internal/agent)
  # Added with milestone 4; each joins once it exists.
  for p in internal/knowledge internal/assessment; do
    if [ -d "$p" ]; then packages+=("$p"); fi
  done
fi
status=0
for p in "${packages[@]}"; do
  log="$(mktemp)"
  set +e
  "$bin/gremlins" unleash --workers "$(nproc)" --timeout-coefficient 3 --threshold-efficacy 80 "./$p" >"$log" 2>&1
  code=$?
  set -e
  summary="$(grep -E '^(Killed|Timed out|Test efficacy|Mutator coverage):' "$log" || true)"
  echo "== $p (exit $code)"
  echo "$summary"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "### Mutation testing: $p"
      echo
      echo '```'
      echo "$summary"
      echo '```'
      echo
      echo '<details><summary>Surviving mutants</summary>'
      echo
      echo '```'
      grep -E '^ +LIVED ' "$log" || echo "none"
      echo '```'
      echo
      echo '</details>'
    } >>"$GITHUB_STEP_SUMMARY"
  fi
  if [ "$code" -ne 0 ]; then
    grep -E '^ +LIVED ' "$log" || tail -20 "$log"
    status=1
  fi
  rm -f "$log"
done
exit "$status"

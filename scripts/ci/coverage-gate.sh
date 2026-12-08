#!/usr/bin/env bash
# Fails when total statement coverage of the whole module, measured across
# packages, drops below the floor in .github/coverage-floor. Raise the
# floor whenever coverage rises; never lower it to make a change pass.
set -euo pipefail
profile="${1:?usage: coverage-gate.sh PROFILE}"
floor="$(tr -d '[:space:]' < "$(dirname "$0")/../../.github/coverage-floor")"
total="$(go tool cover -func="$profile" | awk '/^total:/ { sub("%", "", $NF); print $NF }')"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Coverage: ${total}% (floor ${floor}%)"
    echo
    echo '| Package | Covered statements |'
    echo '| --- | --- |'
    # Blocks repeat once per test binary; a block counts as covered if any
    # run covered it.
    awk -F'[: ]' 'NR > 1 {
        key = $1 ":" $2; stmts[key] = $3; if ($4 > 0) hit[key] = 1
        file[key] = $1
      }
      END {
        for (k in stmts) {
          pkg = file[k]; sub("/[^/]*$", "", pkg); sub("github.com/Rockstarravo/quantumradar/", "", pkg)
          total[pkg] += stmts[k]; if (k in hit) covered[pkg] += stmts[k]
        }
        for (p in total) printf "| %s | %.1f%% |\n", p, 100 * covered[p] / total[p]
      }' "$profile" | sort
  } >> "$GITHUB_STEP_SUMMARY"
fi
if awk -v t="$total" -v f="$floor" 'BEGIN { exit !(t + 0 >= f + 0) }'; then
  echo "coverage ${total}% meets the floor of ${floor}%"
else
  echo "::error::coverage ${total}% is below the floor of ${floor}%"
  exit 1
fi

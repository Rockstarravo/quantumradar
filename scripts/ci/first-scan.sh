#!/usr/bin/env bash
# Checks what the installed collector's first scan did:
#   first-scan.sh JOURNAL ASSET_ID
# It must not have failed, must have observed something, and, once the worker
# has processed it, must have findings from more than one folder.
set -euo pipefail
journal=$1 asset=$2
result=$(sed -n 's/^.*\({"planId":.*}\).*$/\1/p' "$journal" | head -n 1)
[ -n "$result" ] || { echo 'no scan result in the journal' >&2; exit 1; }
echo "$result"
outcome=$(jq -r .outcome <<< "$result") observations=$(jq -r .observations <<< "$result") scan=$(jq -r .scanId <<< "$result")
if [ "$outcome" = failed ] || [ "$observations" -lt 1 ]; then
  echo "the first scan's outcome is $outcome, with $observations observations" >&2
  exit 1
fi
[ "$asset" != - ] || exit 0
psql() { docker compose exec -T postgres psql -U quantumradar -d quantumradar -At -v ON_ERROR_STOP=1 "$@" < /dev/null; }
echo 'How far it got in each folder:'
psql -c "SELECT f->>'name', f->>'state', f->>'sameAs' FROM scan s, jsonb_array_elements(s.note->'folders') f WHERE s.id = '$scan'"
echo 'What it skipped:'
psql -c "SELECT k->>'reason', k->>'count' FROM scan s, jsonb_array_elements(s.note->'skipped') k WHERE s.id = '$scan'"
kinds() { psql -c "SELECT artifact_kind, count(*) FROM finding_assessment WHERE asset_id = '$asset' GROUP BY 1 ORDER BY 1"; }
for _ in $(seq 60); do
  found=$(kinds)
  if grep -q '^package|' <<< "$found" && grep -q '^certificate|' <<< "$found"; then
    echo 'Findings:'
    echo "$found"
    exit 0
  fi
  sleep 2
done
echo "findings from more than one folder expected, got: ${found:-none}" >&2
exit 1

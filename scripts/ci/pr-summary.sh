#!/usr/bin/env bash
# Writes, or updates, one summary comment on a pull request once its CI run
# finishes: each check with its result and time, the coverage, and a link
# to the run. Runs from pr-summary.yml, on the default branch's code.
#
# Everything read from the pull request's run is untrusted, since a pull
# request can rename its jobs: names are reduced to plain characters, and
# the coverage must be a number. Nothing from the run is executed.
#
# Needs: GH_TOKEN REPO RUN_ID HEAD_SHA HEAD_OWNER HEAD_BRANCH
# With DRY_RUN=1 it prints the comment instead of posting it.
set -euo pipefail
: "${REPO:?}" "${RUN_ID:?}" "${HEAD_SHA:?}" "${HEAD_OWNER:?}" "${HEAD_BRANCH:?}"
marker='<!-- quantumradar-pr-summary -->'
[[ "$RUN_ID" =~ ^[0-9]+$ ]] || { echo "::error::bad run id"; exit 1; }
[[ "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "::error::bad head sha"; exit 1; }

# The pull request whose head is exactly this commit. workflow_run lists no
# pull requests for forks, so look it up by branch and check the commit.
pr=$(gh api -X GET "repos/$REPO/pulls" -f state="${PR_STATE:-open}" -f head="$HEAD_OWNER:$HEAD_BRANCH" -f per_page=10 \
  | jq -r --arg sha "$HEAD_SHA" '[.[] | select(.head.sha == $sha) | .number][0] // empty')
if [ -z "$pr" ]; then
  echo "no open pull request has head $HEAD_SHA; nothing to do"
  exit 0
fi

run=$(gh api "repos/$REPO/actions/runs/$RUN_ID")
jobs=$(gh api "repos/$REPO/actions/runs/$RUN_ID/jobs?per_page=100&filter=latest")
run_url=$(jq -r '.html_url' <<<"$run")
[[ "$run_url" =~ ^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+$ ]] || { echo "::error::bad run url"; exit 1; }
conclusion=$(jq -r '.conclusion // "unknown"' <<<"$run" | tr -cd 'a-z_')

# One row per job, by name, so stages group together.
rows=$(jq -r '
  def clean: sub("^Stage [0-9]+ / "; "") | gsub("[^A-Za-z0-9 ·()/.,+✅-]"; "") | gsub("(?i)www\\."; "www ") | .[0:100];
  def icon: if . == "success" then "✅" elif . == "skipped" then "⏭️"
            elif . == "cancelled" then "⚪" elif . == null then "⏳" else "❌" end;
  def secs: if .started_at and .completed_at
            then ((.completed_at | fromdateiso8601) - (.started_at | fromdateiso8601))
            else null end;
  def dur: if . == null then "–" elif . < 60 then "\(.)s"
           else "\((. / 60 | floor))m \((. % 60))s" end;
  .jobs | sort_by(.name)[] | "| \(.conclusion | icon) | \(.name | clean) | \(secs | dur) |"
' <<<"$jobs")
failed=$(jq '[.jobs[] | select(.conclusion != "success" and .conclusion != "skipped" and .conclusion != null)] | length' <<<"$jobs")
total=$(jq '.jobs | length' <<<"$jobs")

coverage="not reported"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
if gh run download "$RUN_ID" --repo "$REPO" --name coverage-total --dir "$dir" >/dev/null 2>&1 \
  && [ -f "$dir/total.txt" ] && [ "$(wc -c <"$dir/total.txt")" -le 16 ]; then
  value=$(tr -d '[:space:]' <"$dir/total.txt")
  if [[ "$value" =~ ^[0-9]{1,3}(\.[0-9]{1,2})?$ ]]; then
    floor=$(gh api "repos/$REPO/contents/.github/coverage-floor" --jq .content | base64 -d | tr -d '[:space:]')
    [[ "$floor" =~ ^[0-9]{1,3}(\.[0-9]{1,2})?$ ]] || floor="?"
    coverage="$value% (floor $floor%)"
  fi
fi

case "$conclusion" in
  success) headline="✅ All $total checks passed" ;;
  *) headline="❌ $failed of $total checks did not pass ($conclusion)" ;;
esac
body=$(cat <<EOF
$marker
### CI summary for ${HEAD_SHA:0:7}

$headline · coverage $coverage · [full run]($run_url)

<details><summary>Every check</summary>

| | Check | Time |
| --- | --- | --- |
$rows

</details>

Updated after each CI run. The run's own summary has coverage by package, Trivy findings and the binaries' checksums.
EOF
)

if [ "${DRY_RUN:-0}" = 1 ]; then
  printf 'pull request #%s\n%s\n' "$pr" "$body"
  exit 0
fi
existing=""
for page in 1 2 3 4 5; do
  comments=$(gh api "repos/$REPO/issues/$pr/comments?per_page=100&page=$page")
  existing=$(jq -r --arg m "$marker" \
    '[.[] | select(.user.login == "github-actions[bot]" and (.body | startswith($m))) | .id][0] // empty' <<<"$comments")
  if [ -n "$existing" ] || [ "$(jq length <<<"$comments")" -lt 100 ]; then break; fi
done
if [ -n "$existing" ]; then
  gh api -X PATCH "repos/$REPO/issues/comments/$existing" -f body="$body" >/dev/null
  echo "updated the summary on #$pr"
else
  gh api -X POST "repos/$REPO/issues/$pr/comments" -f body="$body" >/dev/null
  echo "posted a summary on #$pr"
fi

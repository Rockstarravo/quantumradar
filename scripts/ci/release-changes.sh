#!/usr/bin/env bash
# Read git for-each-ref output. Match the first stable release encountered
# walking backwards, even if an RC shares its commit with the final tag.
set -euo pipefail
declare -A stable=()
while read -r version object peeled; do
  if [[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && $version != "$GITHUB_REF_NAME" ]]; then
    stable[${peeled:-$object}]=yes
  fi
done
range=HEAD
history=$(git rev-list --topo-order HEAD)
while read -r commit; do
  if [[ -n ${stable[$commit]:-} ]]; then
    range="$commit..HEAD"
    break
  fi
done <<< "$history"
echo '## Changes'
echo
git log --reverse --format='- %h %s' "$range" --

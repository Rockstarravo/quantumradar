#!/bin/sh
# Checks a pull request title against Conventional Commits:
#   type(optional-scope)!: summary
# The title becomes the merge commit's description, so it should say what
# changed in the project's usual form.
# usage: scripts/ci/pr-title.sh "TITLE"
set -eu
title=${1:-}
types='feat|fix|docs|ci|build|chore|refactor|perf|test|revert|style|deps|security'
nl='
'
case $title in *"$nl"*) title_ok=false ;; *) title_ok=true ;; esac
if $title_ok && printf '%s' "$title" | grep -Eq "^($types)(\([a-z0-9][a-z0-9-]*\))?!?: [^ ](.*[^ ])?$" &&
  [ "$(printf '%s' "$title" | wc -c)" -le 100 ]; then
  echo "PR title follows Conventional Commits."
  exit 0
fi
echo "::error::PR title must look like 'type(scope): summary', at most 100 characters." >&2
echo "Types: $(echo "$types" | tr '|' ' '). The scope is optional, lowercase, like (console)." >&2
echo "Title given: $title" >&2
exit 1

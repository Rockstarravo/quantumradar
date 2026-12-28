#!/bin/sh
# Checks a pull request title against Conventional Commits:
#   type(optional-scope)!: summary
# The title becomes the merge commit's description, so it should say what
# changed in the project's usual form. Titles are at most 100 characters,
# except from Dependabot, whose grouped titles can be longer and are not
# ours to shorten; they must still have the form.
# usage: scripts/ci/pr-title.sh "TITLE" ["AUTHOR"]
# AUTHOR is the pull request's author login, taken from the pull request
# event by the workflow, never from the title.
set -eu
title=${1:-}
author=${2:-}
types='feat|fix|docs|ci|build|chore|refactor|perf|test|revert|style|deps|security'
nl='
'
case $title in *"$nl"*) title_ok=false ;; *) title_ok=true ;; esac
if [ "$author" = 'dependabot[bot]' ]; then
  length_ok=true
  limit=''
else
  length_ok=false
  [ "$(printf '%s' "$title" | wc -c)" -le 100 ] && length_ok=true
  limit=', at most 100 characters'
fi
if $title_ok && $length_ok &&
  printf '%s' "$title" | grep -Eq "^($types)(\([a-z0-9][a-z0-9-]*\))?!?: [^ ](.*[^ ])?$"; then
  echo "PR title follows Conventional Commits."
  exit 0
fi
echo "::error::PR title must look like 'type(scope): summary'$limit." >&2
echo "Types: $(echo "$types" | tr '|' ' '). The scope is optional, lowercase, like (console)." >&2
echo "Title given: $title" >&2
exit 1

#!/bin/sh
# Fails if a built image holds anything that must never ship: the test-only
# folders (e2e/, tools/ and the browser, accessibility and Semgrep tools
# they install), the repository's sources, Go test files, or package
# manager caches. .dockerignore already keeps these out of the build
# context; this checks the result. Fails too if an image lacks LICENSE or
# THIRD_PARTY_NOTICES.txt, or holds one that differs from this repository's.
# usage: scripts/ci/image-contents.sh IMAGE...
set -eu
[ $# -gt 0 ] || { echo "usage: image-contents.sh IMAGE..." >&2; exit 2; }
cd "$(dirname "$0")/../.."
status=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for image in "$@"; do
  container=$(docker create "$image")
  files=$(docker export "$container" | tar -t)
  for legal in LICENSE THIRD_PARTY_NOTICES.txt; do
    rm -f "$tmp/$legal"
    if ! docker cp "$container:/usr/share/doc/quantumradar/$legal" "$tmp/$legal" >/dev/null 2>&1; then
      echo "::error::$image lacks /usr/share/doc/quantumradar/$legal"
      status=1
    elif ! cmp -s "$legal" "$tmp/$legal"; then
      echo "::error::$image holds a $legal that differs from the repository's"
      status=1
    fi
  done
  docker rm "$container" >/dev/null
  # Whole path components only, so a library named e.g. "taxes" is fine.
  bad=$(printf '%s\n' "$files" | grep -E \
    '(^|/)(e2e|node_modules|@axe-core|axe-core|playwright|ms-playwright|semgrep|\.git|\.bin|testdata)(/|$)|(^|/)(src|tools)/(cmd|internal|semgrep|goreleaser|lint|osv)(/|$)|_test\.go$|(^|/)(package-lock\.json|go\.mod)$' \
    || true)
  if [ -n "$bad" ]; then
    echo "::error::$image ships files that must not leave the repository:"
    printf '%s\n' "$bad" | head -20
    status=1
  else
    echo "$image: $(printf '%s\n' "$files" | wc -l) paths, none from tests or tooling"
  fi
done
exit "$status"

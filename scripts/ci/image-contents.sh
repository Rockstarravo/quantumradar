#!/bin/sh
# Fails if a built image holds anything that must never ship: the test-only
# folders (e2e/, tools/ and the browser, accessibility and Semgrep tools
# they install), the repository's sources, Go test files, or package
# manager caches. .dockerignore already keeps these out of the build
# context; this checks the result.
# usage: scripts/ci/image-contents.sh IMAGE...
set -eu
[ $# -gt 0 ] || { echo "usage: image-contents.sh IMAGE..." >&2; exit 2; }
status=0
for image in "$@"; do
  container=$(docker create "$image")
  files=$(docker export "$container" | tar -t)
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

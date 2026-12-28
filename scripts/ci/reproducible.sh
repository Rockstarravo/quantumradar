#!/bin/sh
# Builds the release binaries twice from the same commit, in two
# different directories with separate Go caches, and fails unless every
# checksum matches: anyone can rebuild a release and get the same bytes.
# usage: scripts/ci/reproducible.sh   (make reproducible builds goreleaser first)
set -eu
root=$(git rev-parse --show-toplevel)
goreleaser=$root/.bin/goreleaser
work=$(mktemp -d)
trap 'git -C "$root" worktree remove --force "$work/a" 2>/dev/null || true
      git -C "$root" worktree remove --force "$work/b" 2>/dev/null || true
      rm -rf "$work"' EXIT

for side in a b; do
  git -C "$root" worktree add --quiet --detach "$work/$side" HEAD
  (
    cd "$work/$side"
    GOCACHE="$work/cache-$side" GOFLAGS=-modcacherw \
      "$goreleaser" release --snapshot --clean --skip=publish,sign >"$work/log-$side" 2>&1 \
      || { cat "$work/log-$side"; exit 1; }
    scripts/ci/release-files.sh
    # The next build has a separate cache. Only the checksums need comparing.
    GOCACHE="$work/cache-$side" go clean -cache
  )
done
if ! diff "$work/a/dist/SHA256SUMS" "$work/b/dist/SHA256SUMS"; then
  echo "::error::two builds of $(git -C "$root" rev-parse --short HEAD) differ"
  exit 1
fi
echo "reproducible: $(wc -l <"$work/a/dist/SHA256SUMS") files identical across two builds"

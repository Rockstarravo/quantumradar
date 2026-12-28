#!/usr/bin/env bash
# Exercise the real workflow graph and CLI validation without signing,
# creating tags or running the installer past its argument parser.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
workflow=.github/workflows/release.yml
go build -C tools -o "$tmp/order" ../scripts/ci/release-order.go
"$tmp/order" "$workflow"
reject() {
  sed "$1" "$workflow" > "$tmp/broken.yml"
  if "$tmp/order" "$tmp/broken.yml" > "$tmp/error" 2>&1; then
    echo "accepted a broken workflow: $1" >&2
    exit 1
  fi
  grep -F "$2" "$tmp/error"
}
reject '/^  approval:/,/^  binaries:/{ /^  binaries:/!d; }' 'missing approval'
reject '/^  images:/,/^  manifest:/s/needs: approval/needs: eligibility/' 'images must depend on approval'
reject 's/needs: \[binaries, images, manifest\]/needs: [binaries, manifest]/' 'publish must depend on images'
reject 's/environment: release/environment: test/' 'release environment'
reject '0,/contents: read/s//contents: write/' 'contents: write'

for version in v0.1.0 v0.1.0-rc.1 v0.1 v0.1.0-beta v0.1.0-rc v0.1.0-rc.1x; do
  result=$(sh deploy/collector/install.sh --version "$version" --stop-here 2>&1 || true)
  case "$version" in
    v0.1.0|v0.1.0-rc.1) [[ "$result" == *'unknown option --stop-here' ]] ;;
    *) [[ "$result" == *'--version must look like'* ]] ;;
  esac
done

# Model both lightweight and annotated refs without creating any tags.
changes=$PWD/scripts/ci/release-changes.sh
git init -q "$tmp/history"
cd "$tmp/history"
git config user.name test
git config user.email test@example.invalid
for msg in original before-rc after-rc; do git commit -qm "$msg" --allow-empty; done
export GITHUB_REF_NAME=v0.1.0
printf 'v0.1.0 %s\nv0.1.0-rc.1 %s\n' "$(git rev-parse HEAD)" "$(git rev-parse HEAD^)" > "$tmp/refs"
"$changes" < "$tmp/refs" > "$tmp/notes"
grep -q original "$tmp/notes"
echo "v0.0.9 annotated $(git rev-parse HEAD^^)" >> "$tmp/refs"
"$changes" < "$tmp/refs" > "$tmp/notes"
if grep -q original "$tmp/notes"; then echo 'included the previous release' >&2; exit 1; fi
grep -q before-rc "$tmp/notes"
grep -q after-rc "$tmp/notes"

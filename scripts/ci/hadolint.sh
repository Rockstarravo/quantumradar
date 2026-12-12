#!/bin/sh
# hadolint: Dockerfile lint, in its image pinned by digest, with the
# repository's .hadolint.yaml. Needs Docker.
# usage: scripts/ci/hadolint.sh
set -eu
image=hadolint/hadolint:v2.14.0@sha256:27086352fd5e1907ea2b934eb1023f217c5ae087992eb59fde121dce9c9ff21e
docker run --rm --network none -v "$PWD/.hadolint.yaml:/.config/hadolint.yaml:ro" -i "$image" \
  hadolint - < Dockerfile

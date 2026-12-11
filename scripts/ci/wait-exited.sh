#!/bin/sh
# usage: wait-exited.sh SERVICE [SECONDS]
# Waits for a one-shot Compose service to exit and fails unless it exited
# with status 0. Unlike `docker compose wait`, it also works when the
# container has already exited.
set -eu
service=$1
deadline=$(( $(date +%s) + ${2:-300} ))
while :; do
  state=$(docker compose ps -a "$service" --format '{{.State}} {{.ExitCode}}')
  case "$state" in
    "exited 0") exit 0 ;;
    exited*) echo "$service exited: $state" >&2; docker compose logs "$service" | grep -v 'Sign in:' >&2; exit 1 ;;
    *) ;;
  esac
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "$service did not exit in time: $state" >&2
    exit 1
  fi
  sleep 2
done

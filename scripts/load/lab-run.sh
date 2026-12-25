#!/usr/bin/env bash
# Runs the M3 load exit gate on one lab machine: builds the server, worker
# and load generator, starts the server and worker against a dedicated
# PostgreSQL database, enrolls the collector fleet and drives the run.
#
# usage: QR_DATABASE_URL=postgres://USER@HOST/DB scripts/load/lab-run.sh WORKDIR [loadgen run flags]
#
# The database must be dedicated to the run: the load generator registers
# assets and uploads millions of observations into it. Add
# pool_max_conns=20 to the URL so the server's pool is not the bottleneck.
# WORKDIR keeps the lab PKI, collector state, logs and report.json, so a
# second run reuses the enrolled fleet. Extra flags go to "loadgen run",
# e.g. -duration 5m for a rehearsal. Exits with the load generator's code:
# 0 if the gate passed, 1 if it failed.
set -euo pipefail

if [ $# -lt 1 ] || [ -z "${QR_DATABASE_URL:-}" ]; then
	sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
fi
work=$1
shift
repo=$(cd "$(dirname "$0")/../.." && pwd)
collectors=${QR_LOAD_COLLECTORS:-100}
mkdir -p "$work/bin"
chmod 700 "$work"
(cd "$repo" && go build -o "$work/bin/" ./cmd/server ./cmd/worker ./cmd/loadgen)
cd "$work"
[ -f pki/root.pem ] || bin/loadgen pki -dir pki

pids=()
# shellcheck disable=SC2317,SC2329 # called by the EXIT trap below
cleanup() { [ ${#pids[@]} -eq 0 ] || kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT
bin/server serve -worker=false -database-url "$QR_DATABASE_URL" -issuer-chain pki/issuer.pem -issuer-key pki/issuer.key \
	-tls-cert pki/server.pem -tls-key pki/server.key -client-ca pki/root.pem \
	-enroll-addr 127.0.0.1:18443 -collector-addr 127.0.0.1:19443 >server.log 2>&1 &
pids+=($!)
bin/worker -database-url "$QR_DATABASE_URL" -poll 200ms >worker.log 2>&1 &
pids+=($!)
for _ in $(seq 50); do
	grep -q '"listening"' server.log 2>/dev/null && break
	sleep 0.2
done

echo "enrolling $collectors collectors (the enrollment listener allows one every 5 s after a burst of 10)"
bin/loadgen prepare -database-url "$QR_DATABASE_URL" -enroll-url https://localhost:18443 -server-ca pki/root.pem \
	-state "$work/state" -collectors "$collectors" >prepare.log 2>&1
status=0
bin/loadgen run -database-url "$QR_DATABASE_URL" -collector-url https://localhost:19443 -server-ca pki/root.pem \
	-state "$work/state" -collectors "$collectors" -report report.json "$@" >/dev/null || status=$?
exit "$status"

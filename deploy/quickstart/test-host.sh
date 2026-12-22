#!/bin/sh
# Preflight check, step 2: the test host's collector. Like an installed
# collector, it enrolls once with its authorization, which gives it its own
# client certificate, then connects to the collector listener with that
# certificate and runs on the same 15-minute schedule as the systemd timer
# that deploy/collector/install.sh sets up. It scans this container's /etc.
set -eu
state=/var/lib/quantumradar
ca=/config/public/ca.pem
if [ ! -e "$state/credentials.pem" ]; then
  while [ ! -e /enroll/authorization ]; do sleep 2; done
  collector enroll -state "$state" -server https://server:8443 -ca "$ca" -authorization-file /enroll/authorization
  rm -f /enroll/authorization
fi
while :; do
  collector managed-run -state "$state" -server https://server:9443 -ca "$ca" \
    -policy /usr/share/quantumradar/quickstart/test-host-policy.json || true
  sleep "${QR_COLLECTOR_INTERVAL:-900}"
done

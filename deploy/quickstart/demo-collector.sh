#!/bin/sh
# Quickstart demo collector: enrolls once with the authorization the seed
# step left, then scans its own /etc every five minutes.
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
    -policy /usr/share/quantumradar/quickstart/demo-policy.json || true
  sleep "${QR_DEMO_INTERVAL:-300}"
done

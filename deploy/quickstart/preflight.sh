#!/bin/sh
# Preflight check, step 1: adds the test host as an operator would. It
# registers the host and its scope, then issues the enrollment its collector
# installs with, unless that collector has enrolled or one is waiting. The
# authorization goes straight to the collector's file, never to the log.
# Every step is safe to repeat.
set -eu
export QR_DATABASE_URL_FILE=/config/server/database-url
asset=7a3e2c1d-5b4f-4e6a-9c8d-0f1e2d3c4b5a
scope=c4d5e6f7-0819-4a2b-8c3d-4e5f60718293
server admin register-asset -id "$asset" -kind host -namespace preflight -external-id preflight-test-host -display preflight-test-host
server admin put-scope -asset "$asset" -scope "$scope" -revision 1 -selectors etc -freshness-hours 24 \
  -detectors x509-certificate,public-key,crypto-config,dpkg-installed,elf-needed
if [ ! -e /test-host-state/credentials.pem ] && [ ! -e /enroll/authorization ]; then
  umask 077
  server admin create-enrollment -asset "$asset" \
    | sed -n 's/.*"authorization":"\([^"]*\)".*/\1/p' > /enroll/authorization.tmp
  [ -s /enroll/authorization.tmp ] || { echo "error: no enrollment authorization" >&2; exit 1; }
  mv /enroll/authorization.tmp /enroll/authorization
fi
echo "preflight check: preflight-test-host added; its collector enrolls and sends its first scan within a minute."

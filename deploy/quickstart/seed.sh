#!/bin/sh
# Quickstart step 2: registers a demo host with a scope over its /etc, and
# issues an enrollment for the demo collector unless it has enrolled or one
# is waiting. Every step is safe to repeat.
set -eu
export QR_DATABASE_URL_FILE=/config/server/database-url
asset=7a3e2c1d-5b4f-4e6a-9c8d-0f1e2d3c4b5a
scope=c4d5e6f7-0819-4a2b-8c3d-4e5f60718293
server admin register-asset -id "$asset" -kind host -namespace demo -external-id demo-collector -display demo-host
server admin put-scope -asset "$asset" -scope "$scope" -revision 1 -selectors etc -freshness-hours 24 \
  -detectors x509-certificate,public-key,crypto-config,dpkg-installed,elf-needed
if [ ! -e /demo-state/credentials.pem ] && [ ! -e /enroll/authorization ]; then
  umask 077
  # The authorization goes straight to the collector's file, never to the log.
  server admin create-enrollment -asset "$asset" \
    | sed -n 's/.*"authorization":"\([^"]*\)".*/\1/p' > /enroll/authorization.tmp
  [ -s /enroll/authorization.tmp ] || { echo "error: no enrollment authorization" >&2; exit 1; }
  mv /enroll/authorization.tmp /enroll/authorization
fi
cat <<MSG

  QuantumRadar is running.

  Console:   https://localhost:10443
  Sign in:   admin / $(cat /config/server/admin-initial-password)
             (you choose a new password at the first sign-in)

  The browser warns about the development certificate. To trust it, save it
  with:  docker compose cp server:/config/public/ca.pem quantumradar-ca.pem
  The demo collector scans its own /etc; findings appear within a minute.
  If something seems wrong:  docker compose exec server quantumradar doctor

MSG

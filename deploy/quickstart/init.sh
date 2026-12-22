#!/bin/sh
# Quickstart step 1, run once as root: writes the development configuration
# to the shared volume and gives each service only its own files.
set -eu
if [ -e /config/.initialized ]; then
  echo "already initialized: /config"
  exit 0
fi
# QR_EXTRA_HOSTS adds space-separated names or addresses to the server's
# certificate, for collectors on other machines.
set --
for h in ${QR_EXTRA_HOSTS:-}; do set -- "$@" -host "$h"; done
server init -dir /config -realm /usr/share/quantumradar/keycloak/quantumradar-realm.json "$@"
chmod 0755 /config /config/public
chown -R 65532:65532 /config/server   # server, worker, welcome, preflight
chown -R 1000:0 /config/keycloak      # Keycloak's user
chown -R 999:999 /config/postgres     # PostgreSQL's user

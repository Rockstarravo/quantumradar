#!/bin/sh
# Quickstart: prints where to sign in. It registers nothing: hosts are added
# from the console (Fleet, Add a host) or with `docker compose --profile
# preflight-check up -d`, which adds one test host the same way.
set -eu
cat <<MSG

  QuantumRadar is running.

  Console:   https://localhost:10443
  Sign in:   admin / $(cat /config/server/admin-initial-password)
             (this password works only until the first sign-in; you choose
             your own there, and it stays after a stop and a new start)

  The browser warns about the development certificate. To trust it, save it
  with:  docker compose cp server:/config/public/ca.pem quantumradar-ca.pem
  Next: add a host in the console (Fleet, Add a host) and install its collector.
  To check the whole path first with a test host on this machine:
         docker compose --profile preflight-check up -d
  If something seems wrong:  docker compose exec server quantumradar doctor

MSG

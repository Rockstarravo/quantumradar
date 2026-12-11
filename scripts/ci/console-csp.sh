#!/bin/sh
# The built console must run under its content security policy: no inline
# script or style and no data: URLs in index.html, and scripts in assets/.
# usage: scripts/ci/console-csp.sh [DIST]   (default web/dist)
set -eu
dist=${1:-web/dist}
if grep -Eq '<script>|<script [^>]*>[^<]|<style|style=|data:' "$dist/index.html"; then
  echo "error: $dist/index.html has inline script, style or data: URLs" >&2
  exit 1
fi
ls "$dist"/assets/*.js >/dev/null

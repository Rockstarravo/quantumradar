#!/bin/sh
# Puts the runner's preinstalled JDK 21 first on PATH, for the Java source
# parser's tests, on amd64 and arm64 runners alike.
set -eu
for home in "${JAVA_HOME_21_X64:-}" "${JAVA_HOME_21_ARM64:-}" "${JAVA_HOME_21_arm64:-}"; do
  if [ -n "$home" ] && [ -x "$home/bin/java" ]; then
    echo "$home/bin" >> "$GITHUB_PATH"
    "$home/bin/java" -version 2>&1 | grep -q 'version "21'
    exit 0
  fi
done
echo "error: no JDK 21 on this runner" >&2
exit 1

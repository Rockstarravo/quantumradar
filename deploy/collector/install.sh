#!/bin/sh
# Installs the QuantumRadar collector as a systemd service with a timer,
# enrolls it once and starts the timer. Run as root on the host to scan.
#
#   sudo sh install.sh --server HOST --ca ca.pem (--authorization-file auth.txt | --ask-authorization) \
#     (--binary ./collector --sha256 HEX | --version vX.Y.Z) [--selector etc=/etc]...
#
# --server        the server's host name or address as the collector
#                 reaches it; enrollment uses port 8443 and scans
#                 port 9443 unless --enroll-url and --collector-url are given
# --ca            the server's CA certificate (public/ca.pem in a quickstart)
# --authorization-file  the one-use enrollment authorization; it is read once
#                 and never placed on a command line
# --ask-authorization   ask for the authorization at the terminal instead,
#                 without showing it, and only if this host still has to enroll
# --binary/--sha256     a collector binary you downloaded, and its checksum
# --version       download that release's collector for this machine and
#                 check it against the release's SHA256SUMS
# --selector      handle=absolute-root, repeatable: what scopes may scan here
#                 (default etc=/etc). The server only ever sees the handle.
# --read-all      let the collector read files only root can read, with
#                 CAP_DAC_READ_SEARCH; without it such files are skipped and
#                 the scan is reported as partial
# --interval      how often the timer runs (systemd time span, default 15min)
# --no-start      install and enroll, but do not enable the timer
set -eu

repo=https://github.com/Rockstarravo/quantumradar
user=quantumradar-collector
state=/var/lib/quantumradar
conf=/etc/quantumradar
bin=/usr/local/bin/quantumradar-collector

die() { echo "install.sh: $*" >&2; exit 2; }

server='' ca='' auth='' ask=0 binary='' sum='' version='' enroll_url='' collector_url=''
selectors='' read_all=0 interval=15min start=1
while [ $# -gt 0 ]; do
  case "$1" in
    --server) server=${2:?}; shift 2 ;;
    --ca) ca=${2:?}; shift 2 ;;
    --authorization-file) auth=${2:?}; shift 2 ;;
    --ask-authorization) ask=1; shift ;;
    --binary) binary=${2:?}; shift 2 ;;
    --sha256) sum=${2:?}; shift 2 ;;
    --version) version=${2:?}; shift 2 ;;
    --enroll-url) enroll_url=${2:?}; shift 2 ;;
    --collector-url) collector_url=${2:?}; shift 2 ;;
    --selector) selectors="$selectors ${2:?}"; shift 2 ;;
    --read-all) read_all=1; shift ;;
    --interval) interval=${2:?}; shift 2 ;;
    --no-start) start=0; shift ;;
    *) die "unknown option $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run as root"
[ "$(uname -s)" = Linux ] || die "the collector runs on Linux only"
if [ -z "$server" ] || [ -z "$ca" ]; then die "--server and --ca are required"; fi
if [ -n "$auth" ] && [ "$ask" = 1 ]; then die "give --authorization-file or --ask-authorization, not both"; fi
if [ -z "$auth" ] && [ "$ask" = 0 ]; then die "--authorization-file or --ask-authorization is required"; fi
[ -f "$ca" ] || die "the CA file does not exist"
if [ -n "$auth" ] && [ ! -f "$auth" ]; then die "the authorization file does not exist"; fi
printf '%s' "$server" | grep -Eq '^[A-Za-z0-9.-]+$|^\[[0-9A-Fa-f:]+\]$' || die "--server must be a host name or address, without a port"
printf '%s' "$interval" | grep -Eq '^[0-9]+(s|min|h)$' || die "--interval must look like 15min"
: "${enroll_url:=https://$server:8443}" "${collector_url:=https://$server:9443}"
for u in "$enroll_url" "$collector_url"; do
  printf '%s' "$u" | grep -Eq '^https://[][A-Za-z0-9.:-]+$' || die "server URLs must be https://host[:port]"
done
[ -n "$selectors" ] || selectors=etc=/etc

# The policy: handles are tokens, roots are plain absolute paths, so the
# JSON needs no escaping.
policy='{"selectors":{'
sep=
for s in $selectors; do
  handle=${s%%=*} root=${s#*=}
  printf '%s' "$handle" | grep -Eq '^[A-Za-z0-9_.:-]{1,96}$' || die "selector handle $handle is not a token"
  printf '%s' "$root" | grep -Eq '^/[A-Za-z0-9_./-]*$' || die "selector root $root must be an absolute path"
  [ -d "$root" ] || die "selector root $root is not a directory"
  policy="$policy$sep\"$handle\":{\"root\":\"$root\",\"exclude\":[]}"
  sep=,
done
policy="$policy}}"

tmp=$(mktemp -d)
tty_mode=
cleanup() {
  if [ -n "$tty_mode" ]; then stty "$tty_mode" </dev/tty 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# The binary, checked before it is installed.
if [ -n "$version" ]; then
  [ -z "$binary" ] || die "give --binary or --version, not both"
  printf '%s' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die "--version must look like v1.2.3"
  case "$(uname -m)" in
    x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) die "no release build for $(uname -m)" ;;
  esac
  name=collector-linux-$arch
  curl -fsSL --proto '=https' -o "$tmp/$name" "$repo/releases/download/$version/$name"
  curl -fsSL --proto '=https' -o "$tmp/SHA256SUMS" "$repo/releases/download/$version/SHA256SUMS"
  sum=$(awk -v n="$name" '$2 == n || $2 == "*" n { print $1 }' "$tmp/SHA256SUMS")
  binary=$tmp/$name
fi
if [ -z "$binary" ] || [ ! -f "$binary" ]; then die "give --binary FILE --sha256 HEX, or --version"; fi
printf '%s' "$sum" | grep -Eq '^[0-9a-f]{64}$' || die "a SHA-256 checksum is required"
[ "$(sha256sum "$binary" | cut -d' ' -f1)" = "$sum" ] || die "the binary does not match its checksum"
install -m 0755 -o root -g root "$binary" "$bin"

# A dedicated account and private state.
if ! id -u "$user" >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir "$state" --shell /usr/sbin/nologin "$user"
fi
install -d -m 0700 -o "$user" -g "$user" "$state"
install -d -m 0755 -o root -g root "$conf"
install -m 0644 -o root -g root "$ca" "$conf/ca.pem"
printf '%s\n' "$policy" > "$tmp/policy.json"
install -m 0644 -o root -g root "$tmp/policy.json" "$conf/policy.json"

# Enroll once, unless this host already is.
if [ ! -e "$state/credentials.pem" ]; then
  if [ "$ask" = 1 ]; then
    # Read without echo from the terminal, so the authorization stays out of
    # the screen, the shell history and every command line.
    # A subshell: a failed redirection of a special built-in ends the script.
    (exec </dev/tty) 2>/dev/null || die "--ask-authorization needs a terminal; use --authorization-file"
    tty_mode=$(stty -g </dev/tty)
    printf 'Paste the enrollment authorization from the console (it is not shown), then press Enter: ' >/dev/tty
    stty -echo </dev/tty
    IFS= read -r token </dev/tty || token=
    stty "$tty_mode" </dev/tty
    tty_mode=
    printf '\n' >/dev/tty
    printf '%s' "$token" | grep -Eq '^[A-Za-z0-9_-]{43}$' || die "that is not an enrollment authorization"
    auth=$tmp/authorization.in
    (umask 077; printf '%s' "$token" > "$auth")
    token=
  fi
  install -m 0600 -o "$user" -g "$user" "$auth" "$tmp/authorization"
  chmod 0711 "$tmp"
  runuser -u "$user" -- "$bin" enroll -state "$state" -server "$enroll_url" -ca "$conf/ca.pem" \
    -authorization-file "$tmp/authorization"
fi

caps=
if [ "$read_all" = 1 ]; then
  caps='AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH'
else
  caps='CapabilityBoundingSet='
fi
cat > /etc/systemd/system/quantumradar-collector.service <<UNIT
[Unit]
Description=QuantumRadar collector: scan due scopes and upload
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=$user
Group=$user
ExecStart=$bin managed-run -state $state -server $collector_url -ca $conf/ca.pem -policy $conf/policy.json
# Exit 1 means a partial scan or a scan left for the next run.
SuccessExitStatus=1
$caps
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$state
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0077
CPUQuota=200%
MemoryMax=4G
UNIT
cat > /etc/systemd/system/quantumradar-collector.timer <<UNIT
[Unit]
Description=Run the QuantumRadar collector every $interval

[Timer]
OnBootSec=2min
OnUnitActiveSec=$interval
RandomizedDelaySec=1min
Persistent=true

[Install]
WantedBy=timers.target
UNIT

if [ "$start" = 1 ]; then
  systemctl daemon-reload
  systemctl enable --now quantumradar-collector.timer
  systemctl start --no-block quantumradar-collector.service
  echo "Installed. Follow it with: journalctl -u quantumradar-collector -f"
else
  echo "Installed and enrolled; the timer is not enabled (--no-start)."
fi

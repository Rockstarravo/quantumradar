#!/bin/sh
# Installs the QuantumRadar collector as a systemd service with a timer,
# enrolls it once, checks it and starts the timer. Run as root on the host
# to scan.
#
#   sudo sh install.sh --server HOST --ca ca.pem (--authorization-file auth.txt | --ask-authorization) \
#     (--binary ./collector --sha256 HEX | --version vX.Y.Z) [--selector etc=/etc]...
#   sudo sh install.sh --check
#   sudo sh install.sh --upgrade (--binary ./collector --sha256 HEX | --version vX.Y.Z)
#   sudo sh install.sh --uninstall [--purge]
#
# --check         test the installed collector without scanning: its
#                 enrollment and certificate, the CA, policy.json and its
#                 folders, and that the server answers it and what it asks
# --upgrade       replace the installed binary, checked like a new one, and
#                 keep the enrollment, settings and spool; then --check
# --uninstall     stop and remove the service, timer, binary and settings;
#                 the enrollment and spool stay in /var/lib/quantumradar
# --purge         with --uninstall: also delete the enrollment, the spool
#                 and the collector's account. Revoke the collector in the
#                 console too, so its certificate is no longer accepted.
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
# --version       vX.Y.Z or vX.Y.Z-rc.N. Download its collector for this machine and
#                 check it against the release's SHA256SUMS
# --selector      handle=absolute-root, repeatable: what scopes may scan here.
#                 Without one, the usual places for crypto (usual_folders
#                 below); those this host does not have are left out. A folder
#                 named here must exist. The server only ever sees the handle.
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

# The usual places for crypto, as handle=root. The console offers a new host
# the same list (usualFolders in web/src/hostScope.ts), and a test fails when
# the two differ: change both.
usual_folders='
etc=/etc
local-etc=/usr/local/etc
local-nginx=/usr/local/nginx/conf
local-certificates=/usr/local/share/ca-certificates
opt=/opt
srv=/srv
dpkg=/var/lib/dpkg
programs=/usr/bin
system-programs=/usr/sbin
local-programs=/usr/local/bin
libraries-amd64=/usr/lib/x86_64-linux-gnu
libraries-arm64=/usr/lib/aarch64-linux-gnu
'

die() { echo "install.sh: $*" >&2; exit 2; }

server='' ca='' auth='' ask=0 binary='' sum='' version='' enroll_url='' collector_url=''
selectors='' read_all=0 interval=15min start=1 mode=install purge=0
while [ $# -gt 0 ]; do
  case "$1" in
    --check) mode=check; shift ;;
    --upgrade) mode=upgrade; shift ;;
    --uninstall) mode=uninstall; shift ;;
    --purge) purge=1; shift ;;
    --server) server=${2:?}; shift 2 ;;
    --ca) ca=${2:?}; shift 2 ;;
    --authorization-file) auth=${2:?}; shift 2 ;;
    --ask-authorization) ask=1; shift ;;
    --binary) binary=${2:?}; shift 2 ;;
    --sha256) sum=${2:?}; shift 2 ;;
    --version)
      version=${2:?}
      # A single argument must match in full, even if it contains newlines.
      case "$version" in *[!v0-9.rc-]*) die "--version must look like v1.2.3 or v1.2.3-rc.1" ;; esac
      printf '%s\n' "$version" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$' ||
        die "--version must look like v1.2.3 or v1.2.3-rc.1"
      shift 2 ;;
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
unit=/etc/systemd/system/quantumradar-collector.service
timer=/etc/systemd/system/quantumradar-collector.timer
[ "$purge" = 0 ] || [ "$mode" = uninstall ] || die "--purge goes with --uninstall"

# check runs the installed collector's own check as its account, with the
# server address the service uses and under the service's own restrictions:
# every setting of its [Service] section, read from the installed file, so
# the check opens folders exactly as a scan does. Its exit status is the
# check's.
check() {
  url=$(sed -n 's/^ExecStart=.* -server \(https:[^ ]*\) .*/\1/p' "$unit")
  [ -n "$url" ] || die "the service file names no server; install again"
  echo "Checking the collector:"
  set -- "$bin" check -state "$state" -server "$url" -ca "$conf/ca.pem" -policy "$conf/policy.json"
  if [ -d /run/systemd/system ]; then
    # Settings go in front of the command, one -p each.
    set -- -- "$@"
    while IFS= read -r setting; do
      [ -z "$setting" ] || set -- -p "$setting" "$@"
    done <<SETTINGS
$(sed -n '/^\[Service\]$/,/^\[/p' "$unit" | grep -E '^[A-Za-z]+=' | grep -Ev '^(Type|ExecStart|SuccessExitStatus)=')
SETTINGS
    checked_with=0
    systemd-run --quiet --wait --pipe --collect "$@" </dev/null || checked_with=$?
  else
    echo "warn  systemd is not running, so this check runs without the service's restrictions"
    checked_with=0
    runuser -u "$user" -- "$@" || checked_with=$?
  fi
  if grep -q '^RestrictSUIDSGID=yes' "$unit"; then
    echo "This service file is from an older installer and stops every scan from opening its folders." >&2
    echo "Run the installer again on this host, as for a new collector. The enrollment is kept." >&2
  fi
  return "$checked_with"
}

installed() { [ -x "$bin" ] && [ -f "$unit" ]; }

# --check, --upgrade and --uninstall keep the installed settings; an option
# that would change one is refused rather than ignored.
settings_given() {
  [ -n "$server$ca$auth$enroll_url$collector_url$selectors" ] || [ "$ask$read_all$start" != 001 ] || [ "$interval" != 15min ]
}
if [ "$mode" != install ] && settings_given; then die "--$mode keeps the installed settings; give no other settings"; fi
if [ "$mode" = check ] || [ "$mode" = uninstall ]; then
  [ -z "$binary$sum$version" ] || die "--$mode takes no binary"
fi

case "$mode" in
  check)
    installed || die "the collector is not installed"
    check
    exit $?
    ;;
  uninstall)
    if [ -f "$timer" ] || [ -f "$unit" ]; then
      systemctl disable --now quantumradar-collector.timer 2>/dev/null || true
      systemctl stop quantumradar-collector.service 2>/dev/null || true
    fi
    rm -f "$timer" "$unit" "$bin"
    rm -rf "$conf"
    systemctl daemon-reload 2>/dev/null || true
    if [ "$purge" = 1 ]; then
      rm -rf "$state"
      if id -u "$user" >/dev/null 2>&1; then userdel "$user"; fi
      echo "Removed the collector, its enrollment, spool and account."
    else
      echo "Removed the collector. Its enrollment and spool stay in $state; --uninstall --purge deletes them."
    fi
    echo "Revoke it in the console (Collectors) so its certificate is no longer accepted."
    exit 0
    ;;
esac
if [ "$mode" = upgrade ]; then
  installed || die "the collector is not installed; install it first"
else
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
  usual=
  if [ -z "$selectors" ]; then selectors=$usual_folders usual=1; fi

  # The policy: handles are tokens, roots are plain absolute paths, so the
  # JSON needs no escaping.
  policy='{"selectors":{'
  sep=
  for s in $selectors; do
    handle=${s%%=*} root=${s#*=}
    printf '%s' "$handle" | grep -Eq '^[A-Za-z0-9_.:-]{1,96}$' || die "selector handle $handle is not a token"
    printf '%s' "$root" | grep -Eq '^/[A-Za-z0-9_./-]*$' || die "selector root $root must be an absolute path"
    [ "$root" != / ] || die "selector root / is the whole host; name the folders to scan"
    # A usual folder may be missing: the collector is told which ones are
    # usual, leaves out those it does not find, and every scan says so.
    default=
    if [ -n "$usual" ]; then
      default=',"default":true'
    else
      [ -d "$root" ] || die "selector root $root is not a directory"
    fi
    policy="$policy$sep\"$handle\":{\"root\":\"$root\",\"exclude\":[]$default}"
    sep=,
  done
  policy="$policy}}"
fi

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
# The version a binary reports, as plain text. Collectors before 0.4 have
# no version command.
version_of() {
  v=$("$1" version 2>/dev/null | head -n 1 | tr -cd 'A-Za-z0-9._+-' | cut -c1-64) || v=
  echo "${v:-an earlier version}"
}
if [ "$mode" = upgrade ]; then old=$(version_of "$bin"); fi
# Replaced by a rename, so a run that is starting never sees half a file.
install -m 0755 -o root -g root "$binary" "$bin.new"
mv -f "$bin.new" "$bin"
if [ "$mode" = upgrade ]; then
  echo "Upgraded the collector from $old to $(version_of "$bin"); the enrollment, settings and spool are kept."
  check || exit $?
  exit 0
fi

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

# The check needs no running service: it uses the files just installed.
checked=0
check || checked=$?
[ "$checked" != 3 ] || die "the server refused this collector; issue a new enrollment in the console"

if [ "$start" = 1 ]; then
  systemctl daemon-reload
  systemctl enable --now quantumradar-collector.timer
  systemctl start --no-block quantumradar-collector.service
  echo "Installed. Follow it with: journalctl -u quantumradar-collector -f"
else
  echo "Installed and enrolled; the timer is not enabled (--no-start)."
fi
if [ "$checked" != 0 ]; then
  echo "The check found problems, listed above. Fix them, then run: sudo sh install.sh --check" >&2
  exit 1
fi

#!/usr/bin/env bash
# A one-minute load smoke: 10 collectors upload 200 observations a second
# through the real server and worker, judged by the same gate as the full
# M3 run (p95 acknowledgement under 500 ms, p95 projection lag under 60 s,
# the full rate, no failed uploads, no duplicates). It catches a change that
# breaks or badly slows the upload path; it is not the capacity test, which
# is scripts/load/lab-run.sh on reference hardware.
#
# usage: QR_DATABASE_URL=postgres://... scripts/ci/load-smoke.sh WORKDIR
# The database must be empty and dedicated to the run, and WORKDIR new or
# empty. Writes the report to WORKDIR/report.json, and a table to
# $GITHUB_STEP_SUMMARY when set.
set -euo pipefail
[ $# -eq 1 ] || { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
work=$1
# A fresh run each time: collectors enrolled against an earlier database
# would not be known to this one.
if [ -e "$work" ] && [ -n "$(ls -A "$work")" ]; then
	echo "$work is not empty; give a new folder" >&2
	exit 2
fi
status=0
QR_LOAD_COLLECTORS=10 "$(dirname "$0")/../load/lab-run.sh" "$work" \
	-duration 60s -rate 200 -seed 20000 -scan-size 100 -drain-timeout 2m || status=$?
report=$work/report.json
if [ ! -s "$report" ]; then
	echo "::error::the load smoke wrote no report"
	tail -50 "$work"/*.log || true
	exit 1
fi
python3 -I - "$report" <<'PY'
import json, os, sys
r = json.load(open(sys.argv[1]))
rows = [
    ("Result", "passed" if r["pass"] else "failed: " + "; ".join(r.get("failures") or [])),
    ("Collectors", r["collectors"]),
    ("Rate (observations/s)", f'{r["achievedRate"]:.0f} of {r["targetRate"]:.0f}'),
    ("Acknowledgement p95", f'{r["ack"]["p95Ms"]:.1f} ms'),
    ("Projection lag p95", f'{r["projectionLag"]["p95Ms"]:.0f} ms'),
    ("Failed scans", r["failedScans"]),
    ("Duplicates", r["duplicates"]),
]
table = "### Load smoke\n\n| | |\n| --- | --- |\n" + "".join(f"| {k} | {v} |\n" for k, v in rows)
print(table)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(table)
PY
exit "$status"

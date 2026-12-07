"""Exercise M1 resource limits with a synthetic six-detector Linux scan."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import tempfile
import time

GIB = 1 << 30
FILE_COUNT = 10_000
CERTIFICATE_COUNT = 1_000
DETECTORS = {
    "x509-certificate@1", "public-key@1", "crypto-config@1",
    "dpkg-installed@1", "elf-needed@1", "proc-maps@1",
}
MARKER = b"synthetic-forbidden-value"


def prepare_fixture(workspace):
    # The scan root's name lets the dpkg detector recognize its status file
    # without spending an additional entry in the traversal budget.
    root = workspace / "dpkg"
    root.mkdir()
    key = workspace / "fixture.key"
    certificate = workspace / "fixture.pem"
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("fixture generation requires OpenSSL")
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
         "-subj", "/CN=" + MARKER.decode(), "-keyout", key, "-out", certificate],
        check=True, stderr=subprocess.DEVNULL,
    )
    certificate_bytes = certificate.read_bytes()
    for index in range(CERTIFICATE_COUNT):
        (root / f"{index}.crt").write_bytes(certificate_bytes + b" " * index)
    subprocess.run([openssl, "pkey", "-in", key, "-pubout", "-out", root / "fixture.pub"], check=True)
    (root / "status").write_text("Package: openssl\nStatus: install ok installed\n")
    (root / "nginx.conf").write_text("ssl_protocols TLSv1.3;\n")
    shutil.copyfile(openssl, root / "fixture.elf")
    current = list(root.iterdir())
    count = FILE_COUNT - len(current)
    size, remainder = divmod(GIB - sum(path.stat().st_size for path in current), count)
    for index in range(count):
        with (root / f"{index}.bin").open("wb") as file:
            file.truncate(size + (index < remainder))
    return root


def run(binary, root, cpu):
    command = [binary, "-root", root, "-pid", str(os.getpid())]
    if cpu is not None:
        command = ["taskset", "-c", str(cpu), *command]
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    result = subprocess.run(command, capture_output=True, timeout=300)
    elapsed = time.monotonic() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu_time = after.ru_utime - before.ru_utime + after.ru_stime - before.ru_stime
    report = json.loads(result.stdout)
    detectors = {observation["detector"] for observation in report["observations"]}
    # Linux reports the largest child RSS, including reaped descendants.
    # At most the collector, the certificate worker, and one other worker
    # are resident concurrently. Three times this maximum is conservative.
    rss_bound_kib = 3 * after.ru_maxrss
    stats = {
        "seconds": round(elapsed, 3),
        "average_cpu_cores": round(cpu_time / elapsed, 3),
        "rss_upper_bound_kib": rss_bound_kib,
        "visited": report["traversal"]["visited"],
        "detectors": sorted(detectors),
        "outcome": report["outcome"],
    }
    print(json.dumps(stats), flush=True)
    return (
        result.returncode == 0 and report["outcome"] == "complete"
        and report["traversal"]["visited"] == FILE_COUNT
        and report["processes"]["inspected"] == 1 and detectors == DETECTORS
        and MARKER not in result.stdout and MARKER not in result.stderr
        and elapsed <= 300 and rss_bound_kib <= 256 * 1024 and cpu_time <= elapsed
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("collector", type=Path)
    parser.add_argument("--cpu", type=int, help="pin the process tree to this allowed Linux CPU")
    parser.add_argument("--runs", type=int, default=3)
    options = parser.parse_args()
    if options.runs < 1:
        parser.error("--runs must be positive")
    ctypes.CDLL("libcrypto.so.3")
    with tempfile.TemporaryDirectory(prefix="qr-resource-benchmark-") as directory:
        root = prepare_fixture(Path(directory))
        results = [run(options.collector.resolve(), root, options.cpu) for _ in range(options.runs)]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

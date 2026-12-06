"""Validate the scanner's synthetic integrated fixture report."""

import collections
import json
from pathlib import Path
import sys

raw = Path(sys.argv[1]).read_text()
report = json.loads(raw)
assert report["outcome"] == "complete", report["outcome"]
assert report["eligible"] == report["inspected"] == 9
counts = collections.Counter(observation["kind"] for observation in report["observations"])
assert counts == {"import": 3, "static_call": 3, "manifest": 5, "config": 1}, counts
detectors = {observation["detector"] for observation in report["observations"]}
assert detectors == {
    "go-stdlib@1", "python-api@1", "java-api@1", "dependency-manifest@1", "source-config@1",
}, detectors
assert {(row["kind"], row.get("algorithm")) for row in report["observations"] if row["kind"] == "static_call"} == {
    ("static_call", "AES"), ("static_call", "SHA-256"),
}
assert {row["library"] for row in report["observations"] if row["kind"] == "manifest"} == {
    "golang.org/x/crypto", "cryptography", "org.bouncycastle:bcprov-jdk18on", "com.google.crypto.tink:tink", "PyNaCl",
}
assert any(row["kind"] == "config" and row["setting"] == "ssl_protocols" and row["value"] == "TLSv1.3"
           for row in report["observations"])
assert all(value not in raw for value in (
    "synthetic-source-marker", "synthetic-example", "Fixture.java", "example.py", "42.0.0",
))
print("Nine committed files scanned, with twelve expected sanitized findings.")

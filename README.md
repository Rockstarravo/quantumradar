# quantumradar
An open-source, vendor-agnostic platform for cryptographic discovery, inventory, quantum vulnerability assessment, and post-quantum readiness.

## Standalone Linux collector (M1 development)

Build with Go 1.26 or newer, then run against a directory you are authorized to inspect.

```sh
go build -o collector ./cmd/collector
./collector -root /absolute/authorized/directory -exclude relative/private-dir
```

The current implementation reports X.509 certificates, public keys, a literal subset of OpenSSL, OpenSSH and nginx crypto settings, allowlisted installed dpkg package names, and allowlisted ELF64 linked library names as JSON. Repeat the optional `-exclude` flag for each root-relative file or directory to omit. Certificate and public key candidate files use `.crt`, `.cer`, `.pem`, `.der`, or `.pub`. OpenSSH single-line keys use `.pub`. Public PEM files use a `PUBLIC KEY` header, and certificate-only PEM bundles use `CERTIFICATE` blocks. Scanning requires Linux with `openat2` and procfs. Run it with least privilege. Linked ELF names describe declared dependencies. Add the optional repeatable `-pid` flag for explicitly authorized process-map inspection. It reads only Linux process maps and reports allowlisted mapped libraries as loaded evidence. Only opaque scan-local locators and aggregate process coverage appear in the report.

The report contains a scope-local traversal summary and opaque locators that change between separate scans. The process returns 0 for a complete scan of the implemented detectors, 1 for a partial or failed scan, and 2 for invalid arguments. See the engineering status for the rest of M1.

All standalone detector parsers use restricted subprocesses and require Linux seccomp support. A candidate that cannot be processed in the restricted worker is counted as an omission.

# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on this repository, or
<https://github.com/Rockstarravo/quantumradar/security/advisories/new>.

Do not open a public issue, pull request or discussion for a suspected
vulnerability. Include what you found, how to reproduce it, the version or
commit, and the impact you expect. Please do not include real secrets,
private keys or data from systems you do not own.

What to expect:

- An acknowledgement within 5 working days.
- An assessment, and a plan or a fix date, within 30 days.
- Credit in the advisory if you want it.

A running server also publishes this contact at
`/.well-known/security.txt` on its operator listener (RFC 9116). That file
covers the QuantumRadar software. For a problem with a particular
deployment, contact the people who run it.

## Supported versions

QuantumRadar has no stable release yet. Fixes land on `main`; once
releases start, the latest release will receive security fixes.

## Scope

In scope: the server, worker, collector and scanner, the operator console,
the quickstart and install scripts in this repository, and the release
artifacts built from it.

Out of scope: findings that need an already compromised host or an
administrator account, missing hardening in the development quickstart
that the documentation already flags as development only, and reports from
automated scanners without a demonstrated impact.

## How the project is defended

The design, threat model and controls are in
[docs/SECURITY.md](docs/SECURITY.md).

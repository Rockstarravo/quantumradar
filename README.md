# quantumradar

[![CI](https://github.com/Rockstarravo/quantumradar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Rockstarravo/quantumradar/actions/workflows/ci.yml?query=branch%3Amain)
[![CodeQL](https://github.com/Rockstarravo/quantumradar/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Rockstarravo/quantumradar/actions/workflows/codeql.yml?query=branch%3Amain)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Rockstarravo/quantumradar/badge)](https://scorecard.dev/viewer/?uri=github.com/Rockstarravo/quantumradar)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

QuantumRadar inventories cryptography on Linux hosts and in source repositories. It shows the evidence for each finding, flags weaknesses that matter today and helps you plan post-quantum migration. You host it yourself.

## Quickstart

From the repository root with Docker and Compose v2, start PostgreSQL, Keycloak and the server with its console and built-in worker.

```sh
docker compose up -d && docker compose logs -f welcome
```

Open [the console](https://localhost:10443), expect a development certificate warning and sign in as `admin` with the password from `welcome`. Change it when prompted.

To try a scan, run `docker compose --profile preflight-check up -d`. Look for `preflight-test-host` and its ranked findings within a minute or two. [Preflight and cleanup](docs/OPERATING.md#preflight-check) explains partial scans and local credentials.

## Add a host

Choose **Fleet → Add a host**, select the authorized folders and run the displayed command on that Linux host. Paste the one-use enrollment authorization at the prompt. [Installation and troubleshooting](docs/OPERATING.md#add-a-host) covers manual enrollment and permissions.

## Production

Prepare DNS, TLS, PostgreSQL 16 and Keycloak. [Verify the release](docs/DEVELOPMENT.md#releases), put `quantumradar` on your PATH and run as the service user.

```sh
quantumradar setup -dir quantumradar
cd quantumradar
docker compose up -d
docker compose exec server quantumradar doctor
```

Follow setup’s Keycloak instructions. Move the generated `collector-root.key` offline and back up the issuer files. See [production setup](docs/OPERATING.md#production) for your own CA, upgrades and separate workers.

## How priority is decided

A vulnerable RSA certificate starts at **Medium** with the default host assumptions. If the data needs five years of secrecy, the priority rises to **High**. Weak cryptography today also ranks High. Findings with insufficient evidence stay **Unknown**. [Priority rules and deadlines](docs/OPERATING.md#how-priority-is-decided) explain each rating.

## Links

[Operations](docs/OPERATING.md) · [Development](docs/DEVELOPMENT.md) · [API](docs/api/openapi.yaml) · [Rule sources](docs/RULE_SOURCES.md) · [Contributing](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md)

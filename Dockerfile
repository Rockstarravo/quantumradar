# Base images are pinned by digest; the tag is kept for readability. To
# refresh one, resolve its tag's current digest and let the Compose
# acceptance workflow build, test and Trivy-scan the result.
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS python
# The scanner runs only the standard library. Drop the packaging tools
# (pip, ensurepip and the wheels they bundle), which it never uses.
RUN rm -rf /usr/local/bin/pip* /usr/local/lib/python3.13/ensurepip \
        /usr/local/lib/python3.13/site-packages/pip \
        /usr/local/lib/python3.13/site-packages/pip-*

FROM eclipse-temurin:21-jdk-jammy@sha256:22f88be5b263ffcbe2e2d70eeea13478a6010736146194f0bfb7f68d91d5bbf1 AS java

FROM node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298 AS web
WORKDIR /web
# Install from the lockfile only, without package scripts, then typecheck
# and build the console.
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src ./src
# The Licences page shows it.
COPY THIRD_PARTY_NOTICES.txt /
RUN npm run build

FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
# The release workflow passes the tag's version, as GoReleaser does for the
# collector binary; other builds report "dev".
ARG VERSION=dev
RUN --mount=type=bind,target=/src \
    CGO_ENABLED=0 GOCACHE=/tmp/build-cache go build -trimpath \
        -ldflags "-buildid= -X main.collectorVersion=${VERSION} -X main.version=${VERSION}" -o /out/ \
        ./cmd/scanner ./cmd/server ./cmd/worker ./cmd/collector ./cmd/quantumradar \
    && rm -rf /tmp/build-cache

# Only git is installed: the scanner reads committed snapshots with it.
# Debian's published security updates are applied at build time, so a
# fix does not wait for the pinned base to be rebuilt; the Trivy gate in
# CI checks the result.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS scanner
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=python /usr/local /usr/local
COPY --from=java /opt/java/openjdk /opt/java/openjdk
COPY --from=build --chmod=0555 /out/scanner /usr/local/bin/scanner
COPY LICENSE THIRD_PARTY_NOTICES.txt /usr/share/doc/quantumradar/
COPY --chmod=0555 deploy/compose/scanner-entrypoint.sh /usr/local/bin/scanner-entrypoint
ENV HOME=/tmp JAVA_HOME=/opt/java/openjdk
ENV PATH="/opt/java/openjdk/bin:${PATH}"
USER 65532:65532
ENTRYPOINT ["/bin/sh", "/usr/local/bin/scanner-entrypoint"]

# Server, worker, collector and the quantumradar admin tool in one image,
# with the built console and the quickstart scripts. compose.yaml and
# deploy/production/compose.yaml run every QuantumRadar service from it.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS server
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build --chmod=0555 /out/server /out/worker /out/collector /out/quantumradar /usr/local/bin/
COPY --from=web /web/dist /usr/share/quantumradar/web
COPY LICENSE THIRD_PARTY_NOTICES.txt /usr/share/doc/quantumradar/
COPY deploy/keycloak/quantumradar-realm.json /usr/share/quantumradar/keycloak/
COPY --chmod=0555 deploy/quickstart/*.sh /usr/share/quantumradar/quickstart/
COPY --chmod=0444 deploy/quickstart/test-host-policy.json /usr/share/quantumradar/quickstart/
# Mount points: volumes created over them take this ownership and mode, so
# the collector's state directory starts private to its user.
RUN install -d -m 0755 /config \
    && install -d -m 0700 -o 65532 -g 65532 /var/lib/quantumradar /enroll /test-host-state
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/server"]

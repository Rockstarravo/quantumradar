# Base images are pinned by digest; the tag is kept for readability. To
# refresh one, resolve its tag's current digest and let the Compose
# acceptance workflow build, test and Trivy-scan the result.
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS python
# The scanner runs only the standard library. Drop the packaging tools
# (pip, ensurepip and the wheels they bundle), which it never uses.
RUN rm -rf /usr/local/bin/pip* /usr/local/lib/python3.13/ensurepip \
        /usr/local/lib/python3.13/site-packages/pip \
        /usr/local/lib/python3.13/site-packages/pip-*

FROM eclipse-temurin:21-jdk-jammy@sha256:d8f38a1b0dd10ea48bfdd161614157d29ef6154ca86371446dcd54cadcda8faf AS java

FROM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src
RUN --mount=type=bind,target=/src \
    CGO_ENABLED=0 GOCACHE=/tmp/build-cache go build -trimpath -o /out/scanner ./cmd/scanner \
    && rm -rf /tmp/build-cache

# Only git is installed: the scanner reads committed snapshots with it.
# Debian's published security updates are applied at build time, so a
# fix does not wait for the pinned base to be rebuilt; the Trivy gate in
# CI checks the result.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS scanner
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=python /usr/local /usr/local
COPY --from=java /opt/java/openjdk /opt/java/openjdk
COPY --from=build --chmod=0555 /out/scanner /usr/local/bin/scanner
COPY --chmod=0555 deploy/compose/scanner-entrypoint.sh /usr/local/bin/scanner-entrypoint
ENV HOME=/tmp JAVA_HOME=/opt/java/openjdk
ENV PATH="/opt/java/openjdk/bin:${PATH}"
USER 65532:65532
ENTRYPOINT ["/bin/sh", "/usr/local/bin/scanner-entrypoint"]

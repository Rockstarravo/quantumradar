FROM python:3.13-slim-bookworm AS python
FROM eclipse-temurin:21-jdk-jammy AS java

FROM golang:1.26-alpine AS build
RUN --mount=type=bind,target=/src \
    cd /src && CGO_ENABLED=0 GOCACHE=/tmp/build-cache go build -trimpath -o /out/scanner ./cmd/scanner \
    && rm -rf /tmp/build-cache

FROM buildpack-deps:bookworm-scm AS scanner
COPY --from=python /usr/local /usr/local
COPY --from=java /opt/java/openjdk /opt/java/openjdk
COPY --from=build --chmod=0555 /out/scanner /usr/local/bin/scanner
COPY --chmod=0555 deploy/compose/scanner-entrypoint.sh /usr/local/bin/scanner-entrypoint
ENV HOME=/tmp JAVA_HOME=/opt/java/openjdk
ENV PATH="/opt/java/openjdk/bin:${PATH}"
USER 65532:65532
ENTRYPOINT ["/bin/sh", "/usr/local/bin/scanner-entrypoint"]

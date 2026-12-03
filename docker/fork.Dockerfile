# The fork's container image, built by .forgejo/workflows/build.yml from glibc
# binaries (upstream's scryer.Dockerfile takes static musl binaries on Alpine).
# The context holds amd64/scryer and amd64/scryer-launcher. Runtime layout and
# environment match upstream's image, so its /config volume and PUID/PGID work
# the same.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG TARGETARCH

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --chmod=0755 ${TARGETARCH}/scryer ${TARGETARCH}/scryer-launcher /opt/scryer/

RUN mkdir -p /config /data

USER 0:0

EXPOSE 8080
VOLUME /config

ENV PUID=1000
ENV PGID=1000
ENV SCRYER_PACKAGE=docker
# The built-in updater installs official releases, never this fork. Docker
# already turns it off; say so explicitly as well.
ENV SCRYER_DISABLE_SELF_UPGRADE=true
ENV TZ=Etc/UTC
ENV UMASK=022
ENV SCRYER_BIND=0.0.0.0:8080
ENV SCRYER_DB_PATH=/config/scryer.db
ENV EXTISM_CACHE_CONFIG=
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

STOPSIGNAL SIGTERM

ENTRYPOINT ["/opt/scryer/scryer-launcher"]

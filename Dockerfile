# syntax=docker/dockerfile:1.7
#
# Production image: ONE binary, `qxp`: the qxp.2 planes
# (Guichet, Poste, Vitrine) and the web server (signed web release under
# /app) in one process (see deploy/production/compose.yml).
#
# The web client is installed from a signed release (`qxp web install`,
# `[web] source = "release"`); this image has no git, bun or compiler at run
# time.
#
# Behind a TLS-intercepting proxy: `--secret id=ca,src=<bundle.pem>`.

ARG RUST_IMAGE=rust:1.94-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim

FROM ${RUST_IMAGE} AS build
# Parallel compile jobs (0 = cargo's default, one per CPU): bound it on a
# shared machine, e.g. `--build-arg CARGO_BUILD_JOBS=4`.
ARG CARGO_BUILD_JOBS=0
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=secret,id=ca,required=false \
    --mount=type=cache,target=/usr/local/cargo/registry \
    sh -ec 'if [ -s /run/secrets/ca ]; then export CARGO_HTTP_CAINFO=/run/secrets/ca; fi; \
      if [ "$CARGO_BUILD_JOBS" != 0 ]; then export CARGO_BUILD_JOBS; else unset CARGO_BUILD_JOBS; fi; \
      cargo build --locked --release -p qxp-planes --bin qxp; \
      install -D -m 0755 target/release/qxp /out/qxp'

FROM ${RUNTIME_IMAGE} AS runtime
# Behind a TLS-intercepting proxy (same `ca` secret as above), apt fetches
# over HTTPS and trusts that bundle for this step only (readable by _apt).
RUN --mount=type=secret,id=ca,required=false,mode=0444 \
    if [ -s /run/secrets/ca ]; then \
      sed -i 's#http://deb.debian.org#https://deb.debian.org#g' /etc/apt/sources.list.d/debian.sources \
      && echo 'Acquire::https::CAInfo "/run/secrets/ca";' > /etc/apt/apt.conf.d/99build-ca; \
    fi \
    && apt-get update \
    # libssl3: OpenSSL libcrypto of the Guichet's token issuer (RSA blind
    # signatures, constant time); TLS stays on rustls.
    && apt-get install -y --no-install-recommends ca-certificates curl libssl3 tini \
    # pg_dump / pg_restore of the server's major version (18, as in the
    # tests) for `qxp db-backup` / `db-restore`: from the PostgreSQL
    # project's signed repository (Debian bookworm ships 15, which refuses
    # a newer server).
    && if [ -s /run/secrets/ca ]; then export CURL_CA_BUNDLE=/run/secrets/ca; fi \
    && curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /usr/share/keyrings/pgdg.asc \
    && echo 'deb [signed-by=/usr/share/keyrings/pgdg.asc] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main' > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client-18 \
    && rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99build-ca \
    && groupadd --system --gid 10001 qxp \
    && useradd --system --uid 10001 --gid qxp --home-dir /app --shell /usr/sbin/nologin qxp \
    && mkdir -p /app/files /app/web /app/planes \
    && chown -R qxp:qxp /app
COPY --from=build /out/qxp /usr/local/bin/
COPY --chown=qxp:qxp files/config.example.toml /app/files/config.example.toml
WORKDIR /app
ENV PRODUCTION=1 \
    QXP_ROOT=/app \
    RUST_LOG=warn
USER qxp
EXPOSE 4560 8090 8091
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/local/bin/qxp", "serve", "--config", "/etc/qxp/planes.toml", "--web", "--listen", "0.0.0.0:8090"]

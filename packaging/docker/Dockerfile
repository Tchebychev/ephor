# All-in-one air-gapped OCI image for CI and offline environments.
# Bundles `ephor` (with its built-in native Rust secrets engine), SHA-256 verified
# OpenGrep/OSV-Scanner binaries, curated Apache 2.0 rules, and a pre-synced 5-ecosystem offline OSV database.

FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
COPY ephor.example.toml ./
COPY rules/secrets/gitleaks.toml ./rules/secrets/gitleaks.toml
RUN cargo build --release --bin ephor

FROM debian:bookworm-slim AS runtime
LABEL org.opencontainers.image.title="ephor" \
      org.opencontainers.image.description="Open-source, offline-first AppSec CLI unifying SAST, SCA, and secret scanning." \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/Tchebychev/ephor"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory /workspace

ENV EPHOR_CACHE_DIR=/opt/ephor/cache \
    EPHOR_RULES_DIR=/opt/ephor/rules \
    PATH="/opt/ephor/cache/bin:${PATH}"

RUN mkdir -p /opt/ephor/cache/bin /opt/ephor/cache/osv-db /opt/ephor/rules

COPY --from=builder /src/target/release/ephor /usr/local/bin/ephor
COPY rules /opt/ephor/rules

# Download SHA-256 verified pinned engines + pre-sync offline OSV databases at build time,
# then verify 100% offline readiness so runtime containers work under `--network=none`.
RUN ephor setup \
    && ephor doctor \
    && chmod -R a+rX /opt/ephor

WORKDIR /workspace
ENTRYPOINT ["ephor"]
CMD ["doctor"]

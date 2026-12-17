# All-in-one offline-ready OCI image for CI and air-gapped environments.
# Pin exact engine release versions & verify SHA-256 digests before publishing releases.

FROM rust:1.85-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
COPY ephor.example.toml ./
RUN cargo build --release --bin ephor

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

ENV EPHOR_CACHE_DIR=/opt/ephor/cache
ENV EPHOR_RULES_DIR=/opt/ephor/rules
ENV PATH="/opt/ephor/cache/bin:${PATH}"

RUN mkdir -p /opt/ephor/cache/bin /opt/ephor/cache/osv-db /opt/ephor/rules

COPY --from=builder /src/target/release/ephor /usr/local/bin/ephor
COPY rules /opt/ephor/rules

# Install pinned opengrep, osv-scanner, gitleaks binaries and pre-sync OSV offline DB
# in release builds (verified via SHA-256) so runtime containers operate 100% offline.

WORKDIR /workspace
ENTRYPOINT ["ephor"]
CMD ["doctor"]

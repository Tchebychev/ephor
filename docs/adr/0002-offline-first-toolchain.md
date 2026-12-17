# ADR 0002: Offline-First Toolchain & SHA-256 Verified Opt-In Sync

- **Status**: Accepted
- **Date**: 2026-12-17

## Context

Security scanners run in regulated enterprise CI pipelines, air-gapped networks, and sensitive developer workstations where silent outbound requests or automatic binary downloads are unacceptable.

## Decision

1. `ephor scan` and `ephor doctor` are strictly **offline by default** and never make network calls.
2. Local binary resolution checks `<cache_dir>/bin` first, then `PATH`.
3. Network downloads happen solely via explicit opt-in commands (`ephor setup`, `ephor update`) isolated in `ephor-toolchain` (`ureq`), with mandatory SHA-256 verification against pinned release artifacts before atomic installation.
4. Official CI and air-gapped distribution ships an all-in-one OCI image (`packaging/docker/Dockerfile`) containing `ephor`, pinned engines, curated rules, and a pre-populated offline OSV DB.

## Consequences

- Safe by default in air-gapped and high-security environments.
- Reproducible CI runs with pinned engine versions and checksums.
- Users running outside Docker get native secret scanning out of the box, and must either have OpenGrep/OSV-Scanner on `PATH` or run `ephor setup` once while online for SAST and SCA.

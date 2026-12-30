# ADR 0002: Offline-First Toolchain & SHA-256 Verified Opt-In Sync

- **Status**: Accepted
- **Date**: 2026-12-17
- **Updated**: 2026-12-30

## Context

Security scanners run in regulated CI pipelines, air-gapped networks, and sensitive developer workstations where silent outbound requests or automatic binary downloads are unacceptable.

## Decision

1. `ephor scan`, `ephor deps`, and `ephor doctor` are strictly **offline by default** and make zero network calls.
2. Local binary resolution checks `<cache_dir>/bin` first, then `PATH`.
3. Toolchain downloads happen solely via explicit opt-in commands (`ephor setup`, `ephor update`) isolated in `ephor-toolchain` (`ureq`), with mandatory SHA-256 verification against pinned release artifacts before atomic installation. `ephor update` refreshes local offline OSV databases across all 7 supported ecosystems (`npm`, `PyPI`, `Go`, `Maven`, `crates.io`, `Packagist`, `NuGet`). Any other outbound CLI action requires explicit opt-in (`--online` for registry dependency resolution or online engine queries, `--upload` / `ephor push` for **ephor Server** ingestion).
4. Official CI and air-gapped distribution ships an all-in-one OCI image (`packaging/docker/Dockerfile`) containing `ephor`, SHA-256 verified OpenGrep and OSV-Scanner binaries, curated Apache 2.0 rules, and pre-synced offline OSV databases verified under `--network=none`.

## Consequences

- Safe by default in air-gapped and high-security environments with reproducible, checksum-pinned CI runs.
- Outside Docker, native secret scanning and offline lockfile parsing work out of the box from a single binary; SAST and SCA require OpenGrep/OSV-Scanner on `PATH` or a one-time online `ephor setup`.

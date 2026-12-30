# ADR 0001: Rust Meta-Orchestrator with Strangler Fig Architecture

- **Status**: Accepted
- **Date**: 2026-12-17
- **Updated**: 2026-12-30

## Context

`ephor` unifies SAST, SCA, and Secret scanning under Apache 2.0. Building all three native analysis engines from scratch before shipping V1 would delay real-world feedback, whereas building a wrapper in a scripting language would block a clean transition to high-performance native engines.

## Decision

1. Implement `ephor` in **Rust** as a synchronous (`rayon`/threads), statically distributable Cargo workspace (originally 5 CLI crates; expanded to 7 CLI/library crates plus `ephor-server` per [ADR 0006](./0006-ephor-server-architecture.md) and [ADR 0010](./0010-dependency-graph.md)).
2. Orchestrate specialized OSS and native engines behind a strict `Scanner` trait: **OpenGrep** (SAST), **OSV-Scanner** (SCA), native Rust **ephor-secrets** (Secrets, migrated from optional legacy **Gitleaks** per [ADR 0005](./0005-native-rust-secrets-engine.md)), plus a generic **CLI-to-SARIF** plugin bridge (`[[plugins]]`).
3. Isolate `ephor-core` from CLI, HTTP, async runtimes, and third-party engine schemas so each pillar migrates incrementally to native Rust (`Secrets` completed -> `SCA` lockfile/resolver graphs completed, vulnerability matching next -> `SAST`) without breaking CLI contracts, `ephor.toml`, baselines, fingerprints, or SARIF output.

## Consequences

- Fast delivery of a production-useful V1 vertical slice with zero language rewrite as native engines replace adapters.
- `ephor-core` stays small, synchronous (no `tokio`), and reusable by both **ephor CLI** and **ephor Server**.
- Higher onboarding curve for core Rust contributors, mitigated by keeping most security rule contributions declarative in `rules/`.

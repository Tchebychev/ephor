# ADR 0001: Rust Meta-Orchestrator with Strangler Fig Architecture

- **Status**: Accepted
- **Date**: 2026-12-17

## Context

`ephor` aims to become an open-source reference AppSec CLI unifying SAST, SCA, and Secret scanning under Apache 2.0. Building all three native analysis engines from scratch before shipping V1 would delay real-world feedback, whereas building a throwaway wrapper in a scripting language would block a future transition to high-performance native engines.

## Decision

1. Implement `ephor` in **Rust** as a synchronous (`rayon`/threads), statically distributable 5-crate workspace.
2. In V1, orchestrate specialized OSS engines behind a strict `Scanner` trait: **OpenGrep** (SAST), **OSV-Scanner** (SCA), and **Gitleaks** (Secrets), plus a generic **CLI-to-SARIF** plugin bridge.
3. Isolate `ephor-core` from third-party schemas so each pillar can be replaced by a native Rust engine (`Secrets -> SCA -> SAST`) without breaking CLI contracts, configuration, baselines, or SARIF output.

## Consequences

- Fast delivery of a production-useful V1 vertical slice.
- Zero language rewrite when transitioning to native Tree-sitter SAST, native lockfile SCA, and native Rust secret scanning.
- Slightly higher onboarding curve for core Rust contributors, mitigated by keeping `core` synchronous (no `tokio`) and keeping 90% of security contributions in declarative `rules/`.

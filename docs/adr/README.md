# Architecture Decision Records (ADRs)

This directory records the durable architectural decisions for **ephor CLI** and **ephor Server**. Domain terms follow [GLOSSARY.md](../../GLOSSARY.md).

## Index

| ADR | Title | Status | Scope |
|---|---|---|---|
| [0001](./0001-rust-meta-orchestrator-strangler-fig.md) | Rust Meta-Orchestrator with Strangler Fig Architecture | Accepted | Rust workspace layout, `Scanner` trait, incremental native migration |
| [0002](./0002-offline-first-toolchain.md) | Offline-First Toolchain & SHA-256 Verified Opt-In Sync | Accepted | Zero-network default, pinned SHA-256 installs, air-gapped OCI image |
| [0003](./0003-canonical-finding-and-fingerprinting.md) | Canonical Finding Model, Stable Fingerprinting & Fail-Closed Policy | Accepted | Normalized schema, SHA-256 fingerprints, inline ignores, `0/1/2` exit codes |
| [0004](./0004-workflow-semver-semantic-release.md) | Trunk Based Development, Conventional Commits, SemVer & Semantic Release | Accepted | Branching, Conventional Commits, `release-plz` bare SemVer tags, PR format |
| [0005](./0005-native-rust-secrets-engine.md) | Native Rust Secrets Detection Engine | Accepted | Built-in `ephor-secrets` engine, 155 Apache 2.0 rules, validators, `GitHistoryBackend` |
| [0006](./0006-ephor-server-architecture.md) | ephor Server Architecture, PostgreSQL Queue, Push Ingestion & MSRV 1.94 | Accepted (amended by [0008](./0008-opt-in-server-side-scanning.md)) | Monorepo `ephor-server`, `axum` + `sqlx`, `SKIP LOCKED` queue, Push default, MSRV `1.94` |
| [0007](./0007-git-reference-scopes.md) | Git Reference Scan Scopes and Removal of PR/MR Delta | Accepted | Distinct branch/tag `TrackedReference` scopes, project-wide triage, no PR/MR Delta |
| [0008](./0008-opt-in-server-side-scanning.md) | Opt-In Server-Side Scanning, Isolated Scanner Workers & Capacity Reporting | Accepted | `--role scanner`, `ephor-scanner` image, hardened Git fetch, schedules, slot capacity |
| [0009](./0009-organization-scoped-security-gates.md) | Organization-Scoped Security Gates with Nested Expressions | Accepted | Named org/project Security Gates, bounded nested `and`/`or` expressions, RBAC |
| [0010](./0010-dependency-graph.md) | Dependency Graphs from Lockfiles with Opt-In Registry Resolution | Accepted | `ephor-lockfiles`, `ephor-resolver` without build tools, OSV matching, snapshots |
| [0011](./0011-public-scm-repositories.md) | Public GitHub and GitLab Repositories | Accepted | Public `github.com`/`gitlab.com` import, anonymous Git, shared PG pacing, fixed cache |

## Consolidation History

Earlier incremental records (`0009`–`0017`) were consolidated into the current numbering while preserving `0001`–`0008` stability:

| Former record(s) | Consolidated into |
|---|---|
| `0016` (PR/MR Delta removal) | [0007](./0007-git-reference-scopes.md) |
| `0017` (Scanner worker capacity) | [0008](./0008-opt-in-server-side-scanning.md) |
| `0009`, `0010`, `0011` (Security Gates) | [0009](./0009-organization-scoped-security-gates.md) |
| `0012` (Dependency graphs) | [0010](./0010-dependency-graph.md) |
| `0013`, `0014`, `0015` (Public SCM repositories) | [0011](./0011-public-scm-repositories.md) |

## Conventions

- File naming: `NNNN-kebab-case-slug.md` (zero-padded sequential numbering).
- Required sections: **Status**, **Date** (plus **Updated** when consolidated or amended), **Context**, **Decision**, **Alternatives Considered** (when trade-offs were rejected), and **Consequences**.
- Keep ADRs focused on enduring architectural contracts and trade-offs rather than transient migration numbers or line-level implementation details.

# ephor Domain Glossary

This glossary defines the canonical domain vocabulary shared across **ephor CLI**, **ephor Server**, API contracts, database schemas, UI labels, ADRs, and tests (resolved in [`Tchebychev/ephor#43`](https://github.com/Tchebychev/ephor/issues/43)).

## Canonical Terms

- **ephor CLI**: Offline-first static analysis binary that runs the SAST, SCA, and Secrets engines to produce a canonical `ScanReport` (and optional opt-in upload to **ephor Server**). _Avoid_: standalone scanner, server agent.
- **ephor Server**: Self-hosted web platform and HTTP API that ingests `ScanReport` (and SARIF 2.1.0) payloads in Push mode, correlates **Finding**s into persistent **Alert**s over time, and orchestrates collaborative triage, RBAC, webhooks, and PR/MR feedback. _Avoid_: dashboard only, scan orchestrator.
- **Organization**: Root administrative scope grouping **Project**s and **Team**s within an **ephor Server** instance. A default **Organization** is bootstrapped on startup while preserving multi-organization support in the schema. _Avoid_: SaaS tenant, workspace.
- **Team**: Cross-functional group of users granted role-based access to one or more **Project**s via an N:N relationship (allowing both product ownership and AppSec oversight). _Avoid_: AD group, department.
- **Project**: Security tracking unit identified by `(organization_id, slug)`, corresponding by default to a single Git repository, with optional `subpath` support for monorepos and immutable SCM repository ID binding. _Avoid_: repo, application.
- **TrackedBranch**: Git branch (the repository's default branch plus any configured protected or release branches) for which **ephor Server** maintains the current presence state of **Alert**s. Pull Request / Merge Request scans are evaluated as isolated deltas against the target **TrackedBranch** without mutating its state. _Avoid_: environment.
- **ScanRun**: An execution of **ephor CLI** ingested by **ephor Server** for a **Project**, recording commit SHA, branch or PR/MR context, scan mode (`full`, `diff`, `staged`), and per-pillar `EngineStatus`. _Avoid_: job, build, raw report.
- **Finding**: Point-in-time detection emitted in a `ScanReport` by an **ephor CLI** engine (or imported from SARIF 2.1.0), identified by its deterministic SHA-256 `Fingerprint` computed by `ephor-core`. _Avoid_: persistent vulnerability, alert.
- **Alert**: Persistent entity tracked over time by **ephor Server** for a given `Fingerprint` on a **Project** and **TrackedBranch**. Holds immutable `first_seen_at` / `first_seen_commit`, current metadata from the latest **ScanRun** (`location`, redacted `snippet`, `severity`, `remediation`, `last_seen_at`, `last_seen_commit`), presence state (`Open`, `Fixed`, `SuppressedInCode`), and any active **TriageDecision**. _Avoid_: server finding, ticket, issue.
- **AlertEvent**: Immutable append-only audit entry attached to an **Alert**, recording creation, state transitions (`Fixed`, `Reopened`, `SuppressedInCode`), severity changes, **TriageDecision** changes, and human comments. _Avoid_: log, mutable history.
- **TriageDecision**: Justified human disposition (`FalsePositive`, `AcceptedRisk` with optional `expires_at` returning the **Alert** to `Open` on expiry, or `Mitigated` — including revoked secrets still present in Git history) requiring a non-empty `reason` and scoped to `(Project, Fingerprint)` so decisions propagate across all branches and PR/MRs of the same **Project**. _Avoid_: code suppression, ignore.
- **SuppressedInCode**: Presence state of an **Alert** whose **Finding** was intentionally suppressed in Git via inline `ephor:ignore[...]` annotations or `.ephor-baseline.json`. Audited separately from `Fixed`, non-blocking by default, and never silently overridden by **ephor Server** in V1. _Avoid_: `Fixed`, silent ignore.

## Lifecycle & Scope Summary

```text
Organization (1..N)
 ├── Team (N:N via team_project_roles) ──▶ Project (organization_id, slug, optional subpath)
 │                                           ├── TrackedBranch (default + protected branches)
 │                                           ├── TriageDecision scoped to (Project, Fingerprint)
 │                                           └── ScanRun (full | diff | staged, branch or PR delta)
 │                                                 └── Finding (SHA-256 Fingerprint)
 │                                                       └── correlates into Alert (per Project, TrackedBranch, Fingerprint)
 │                                                             └── AlertEvent (append-only timeline)
```

- Only a `full` **ScanRun** on a **TrackedBranch**, and only for each pillar whose engine reported `EngineStatus::Succeeded`, may transition absent active **Alert**s of that pillar to `Fixed`.
- Reappearance of a previously `Fixed` `Fingerprint` automatically transitions the existing **Alert** back to `Open` with a `Reopened` **AlertEvent** (never creating a duplicate **Alert**).
- **ephor Server** never stores full repository source code and enforces defense-in-depth redaction on all `Secrets` findings at ingestion.

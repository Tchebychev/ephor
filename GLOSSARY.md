# ephor Domain Glossary

This glossary defines the canonical domain vocabulary shared across **ephor CLI**, **ephor Server**, API contracts, database schemas, UI labels, ADRs, and tests (resolved in [`Tchebychev/ephor#43`](https://github.com/Tchebychev/ephor/issues/43)).

## Canonical Terms

- **ephor CLI**: Offline-first static analysis binary that runs the SAST, SCA, and Secrets engines to produce a canonical `ScanReport` (and optional opt-in upload to **ephor Server**). _Avoid_: standalone scanner, server agent.
- **ephor Server**: Self-hosted web platform and HTTP API that ingests `ScanReport` (and SARIF 2.1.0) payloads in Push mode by default, optionally orchestrates server-side **ScanJob**s via **Scanner**s, correlates **Finding**s into persistent **Alert**s over time, and governs collaborative triage, RBAC, and webhooks. _Avoid_: dashboard only.
- **Organization**: Root administrative scope grouping **Project**s and **Team**s within an **ephor Server** instance. A default **Organization** is bootstrapped on startup while preserving multi-organization support in the schema; each **Organization** has one default **SecurityGate**. _Avoid_: SaaS tenant, workspace.
- **SecurityGate**: Named security policy owned by an **Organization**, selected as its default or overridden by a **Project**. It contains a **SecurityGateExpression** over per-pillar minimum severity and maximum active **Alert** counts by pillar and severity. _Avoid_: quality gate.
- **SecurityGateExpression**: Bounded Boolean policy made of **SecurityGateCondition** leaves and nested groups combined with `AND` or `OR`. Each leaf represents a violated condition; the Gate fails when the complete expression is true. _Avoid_: arbitrary executable policy.
- **SecurityGateCondition**: One violation predicate in a **SecurityGateExpression**: a minimum severity for a pillar, or a maximum number of active, untriaged **Alert**s for an exact pillar and severity. _Avoid_: quality rule.
- **Team**: Cross-functional group of users granted role-based access to one or more **Project**s via an N:N relationship (allowing both product ownership and AppSec oversight). _Avoid_: AD group, department.
- **Project**: Security tracking unit identified by `(organization_id, slug)`, corresponding by default to a single Git repository, with optional `subpath` support for monorepos and immutable SCM repository ID binding. A **Project** inherits its **Organization**'s default **SecurityGate** unless it has an explicit override. _Avoid_: repo, application.
- **TrackedReference**: A branch or tag belonging to a **Project**, identified by its full Git reference. A branch and a tag can share a short name without sharing alerts. The console only lists references with a successful scan, including scans with no findings. _Avoid_: environment.
- **TrackedBranch**: A branch **TrackedReference**. A **Project** can have a configured default branch before it has any scanned branch.
- **ScanRun**: Result of a security analysis for a **Project** — produced either by **ephor CLI** in Push mode or by a **Scanner** executing a **ScanJob** — recording commit SHA, Git reference, scan mode (`full`, `diff`, `staged`), and per-pillar `EngineStatus`. _Avoid_: job, build, raw report.
- **ScanJob**: Server-initiated request to analyze a **Project** on a target **TrackedReference** (`Queued`, `Running`, `Succeeded`, `Failed`, or `Cancelled`), linked to the resulting **ScanRun** upon completion. _Avoid_: build, pipeline, scan run.
- **ScanJobLog**: Read-only, ordered record of sanitized execution progress for one **ScanJob**, visible to **Project** readers and retained under its **Organization**'s ephemeral scan retention policy. _Avoid_: shell session, raw stdout/stderr.
- **ScanSchedule**: Periodic rule configured at the **Project** or **Organization** level (using a 5-field POSIX cron expression and IANA timezone) that creates **ScanJob**s automatically for its target references. Organization-level **ScanSchedule**s materialize per-project schedule rows for either an explicit project subset or all current and future organization projects. _Avoid_: cron, timer.
- **Scanner**: Opt-in isolated worker that executes **ScanJob**s against linked repositories in an ephemeral workspace and feeds the resulting **ScanRun** into **ephor Server** correlation. _Avoid_: agent, runner.
- **Finding**: Point-in-time detection emitted in a `ScanReport` by an **ephor CLI** engine (or imported from SARIF 2.1.0), identified by its deterministic SHA-256 `Fingerprint` computed by `ephor-core`. _Avoid_: persistent vulnerability, alert.
- **DependencyGraph**: Packages one manifest or lockfile depends on, with the parent-to-child links between them, their origin (public, private registry, Git, local path, workspace) and how complete the links are (`complete`, `partial`, `flat`). A **ScanRun** of the SCA pillar carries the graphs of its target; **ephor Server** keeps those of the latest `full` one per **TrackedReference**. A "dependency tree" is how a **DependencyGraph** is displayed. _Avoid_: SBOM, inventory, tree (for the data itself).
- **Alert**: Persistent entity tracked over time by **ephor Server** for a given `Fingerprint` on a **Project** and **TrackedReference**. Holds immutable `first_seen_at` / `first_seen_commit`, current metadata from the latest **ScanRun** (`location`, redacted `snippet`, `severity`, `remediation`, `last_seen_at`, `last_seen_commit`), presence state (`Open`, `Fixed`, `SuppressedInCode`), and any active **TriageDecision**. _Avoid_: server finding, ticket, issue.
- **AlertEvent**: Immutable append-only audit entry attached to an **Alert**, recording creation, state transitions (`Fixed`, `Reopened`, `SuppressedInCode`), severity changes, **TriageDecision** changes, and human comments. _Avoid_: log, mutable history.
- **TriageDecision**: Justified human disposition (`FalsePositive`, `AcceptedRisk` with optional `expires_at` returning the **Alert** to `Open` on expiry, or `Mitigated` — including revoked secrets still present in Git history) requiring a non-empty `reason` and scoped to `(Project, Fingerprint)` so decisions propagate across branches and tags of the same **Project**. _Avoid_: code suppression, ignore.
- **SuppressedInCode**: Presence state of an **Alert** whose **Finding** was intentionally suppressed in Git via inline `ephor:ignore[...]` annotations or `.ephor-baseline.json`. Audited separately from `Fixed`, non-blocking by default, and never silently overridden by **ephor Server** in V1. _Avoid_: `Fixed`, silent ignore.

## Lifecycle & Scope Summary

```text
Organization (1..N)
 ├── SecurityGate (default 1, named policies 0..N)
 ├── ScanSchedule (0..N organization-level, materialized per target Project)
 ├── Team (N:N via team_project_roles) ──▶ Project (organization_id, slug, optional subpath)
 │                                           └── inherits Organization default or overrides SecurityGate
 │                                           ├── TrackedReference (0..N branches or tags)
 │                                           ├── ScanSchedule (0..N) ──▶ ScanJob (Queued..Succeeded|Failed|Cancelled) ──▶ ScanRun
 │                                           ├── TriageDecision scoped to (Project, Fingerprint)
 │                                           └── ScanRun (full | diff | staged, Git reference)
 │                                                 └── Finding (SHA-256 Fingerprint)
 │                                                       └── correlates into Alert (per Project, scope, Fingerprint)
 │                                                             └── AlertEvent (append-only timeline)
```

- A `full` **ScanRun** on a **TrackedReference** may transition absent active **Alert**s to `Fixed` only on that same reference, and only for pillars whose engines succeeded.
- Reappearance of a previously `Fixed` `Fingerprint` automatically transitions the existing **Alert** back to `Open` with a `Reopened` **AlertEvent** (never creating a duplicate **Alert**).
- **ephor Server** never persists repository source code and enforces defense-in-depth redaction on all `Secrets` findings at ingestion.

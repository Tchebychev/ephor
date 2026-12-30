# ADR 0009: Organization-Scoped Security Gates with Nested Expressions

- **Status**: Accepted
- **Date**: 2026-12-21
- **Updated**: 2026-12-30

## Context

A single scalar minimum-severity threshold cannot express distinct rules per pillar (`sast`, `sca`, `secrets`), alert-count ceilings, reusable named policies, or mixed Boolean logic such as `(A AND B) OR C`. Policies must stay isolated per **Organization**, bounded, and deterministic without introducing an arbitrary executable policy language.

## Decision

1. **Organization-owned named policies**:
   - Each **Organization** owns named **SecurityGate**s, including one mandatory default Gate (new organizations default to `HIGH` across SAST, SCA, and Secrets).
   - A **Project** inherits its organization default unless an `Admin` assigns an explicit project override.
2. **Bounded recursive `SecurityGateExpression`**:
   - Represent each Gate's canonical policy as a recursive tree rooted in a Boolean group (`and` or `or`) containing **SecurityGateCondition** leaves and nested groups:
     - `severity_threshold`: violated when an open, untriaged **Alert** in the selected `pillar` reaches or exceeds `minimum_severity`.
     - `maximum_alerts`: violated when the count of open, untriaged **Alert**s for an exact `(pillar, severity)` exceeds `maximum_count` (only the excess count contributes to `blocking_alerts`).
   - Each leaf evaluates to `true` when violated; the Gate fails when the root expression evaluates to `true`.
   - Enforce validation bounds: at most **18 condition leaves** and **8 group levels** (including the root); reject empty groups and duplicate condition targets (at most one `severity_threshold` per pillar and one `maximum_alerts` per `(pillar, severity)`).
3. **Evaluation & verdict lifecycle**:
   - Report every violated leaf in `failed_conditions`, but count `blocking_alerts` only from violated leaves in branches contributing to a failing root expression (`0` when the Gate passes).
   - **ScanRun** verdicts record the Gate evaluated when the scan completed. Live **Alert** views evaluate against the currently assigned Gate; updating or reassigning a Gate does not rewrite historical **ScanRun** verdicts.
4. **RBAC & deletion safety**:
   - Only Organization `Admin`s may create, update, delete, change the organization default, or assign a Gate to a **Project**. `SecurityLead`s may read Gate definitions.
   - A Gate cannot be deleted while it is the organization default or assigned to any **Project**.
5. **Backward-compatible API contract**:
   - Return `expression` as the canonical API representation while preserving legacy `conditions` and `condition_logic` projections: flat expressions map identically, whereas nested expressions flatten their leaves under `or` so older clients fail closed.
   - Accept legacy flat `conditions` + `condition_logic` requests for flat Gates (defaulting to `or`; omitting `condition_logic` on update preserves the current flat operator). Reject legacy updates to nested Gates with `409 Conflict` so clients must send `expression`.
   - Retain legacy scalar `quality_gate_min_severity` fields for compatibility alongside `default_security_gate_id` and `security_gate_id`.

## Alternatives Considered

- **Single scalar severity threshold or flat single-operator condition list**: Simpler, but cannot express per-pillar rules, count caps, or mixed `AND`/`OR` policies without duplicating conditions.
- **Single-level nesting only**: Handles `AND`-within-`OR`, but cannot represent arbitrary nesting such as `A AND (B OR C)`.
- **General-purpose policy language**: Adds validation, documentation, and security-sensitive interpretation complexity beyond what AppSec Gate policies require.
- **Sharing Gates across Organizations**: Introduces cross-organization ownership and authorization concerns without a current requirement.

## Consequences

- Organization ownership is enforced by both API authorization and PostgreSQL foreign keys; Admins must reassign a default or project override before deleting a Gate.
- Policy or assignment changes take effect immediately in live **Alert** views while historical **ScanRun** verdicts remain immutable.
- Legacy API clients receive a conservative, fail-closed projection for nested Gates (which may over-block) and must use `expression` to display or edit nested policies accurately.

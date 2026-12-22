# ADR 0010: Configurable Security Gate condition logic

- **Status**: Superseded by ADR 0011
- **Date**: 2026-12-22

## Context

[ADR 0009](./0009-organization-scoped-security-gates.md) introduced per-pillar severity thresholds and alert-count limits, combined with `OR` semantics. Organizations need to express both policies that fail on any violated condition and policies that fail only when all selected conditions are violated.

The operator changes the outcome of scans and must be explicit, persisted, and visible in the Security Gate editor. Existing policies and API clients must retain their current verdicts.

## Decision

- Persist one `condition_logic` operator on each Security Gate: `or` or `and`.
- `or` fails a Gate when at least one configured condition is violated. `and` fails it only when every configured condition is violated.
- Preserve `or` as the default for existing Gates, new Gates, and API requests that omit the operator. Updating an existing Gate without the field leaves its current operator unchanged.
- A Gate that passes has zero `blocking_alerts`; individual violated conditions may still be reported in the scan summary.

## Consequences

- Gate list/create/update responses expose `condition_logic`; the editor lets an organization Admin choose `OU` or `ET`.
- A database constraint accepts only `and` and `or`, while API validation/deserialization rejects other values.
- Existing scan verdicts remain historical; the selected operator is applied to future scans and live Gate evaluations.

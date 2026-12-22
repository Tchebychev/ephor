# ADR 0011: Nested Security Gate expressions

- **Status**: Accepted
- **Date**: 2026-12-22

## Context

[ADR 0009](./0009-organization-scoped-security-gates.md) defined a flat list of typed conditions, and [ADR 0010](./0010-configurable-security-gate-condition-logic.md) added one `AND` or `OR` operator per Gate. A single operator cannot represent policies such as `(A AND B) OR C` without duplicating conditions or changing their meaning.

The policy language must remain bounded and deterministic. Conditions continue to use the existing allowlisted violation predicates; administrators only need to compose them with nested Boolean groups.

## Decision

- Represent a Gate's canonical policy as a recursive expression with a root group and child condition or group nodes. Each group combines its children with `and` or `or`.
- A condition evaluates to true when it is violated; the Gate fails when the root expression evaluates to true.
- Limit expressions to 18 condition leaves and 8 group levels, including the root. Reject empty groups and duplicate condition targets.
- Preserve `conditions` and `condition_logic` requests as a legacy flat form. Convert them to one expression group, defaulting to `or`; updates that omit the legacy operator preserve the current flat operator.
- Return `expression` as the canonical API representation. Keep `conditions` and `condition_logic` as legacy projections: flat expressions map exactly, while nested expressions flatten their leaves and use `or` so older evaluators fail closed. Reject legacy updates to nested Gates with `409 Conflict`; clients must send `expression`.
- Backfill existing Gates as flat expression groups, preserving their current operator. Keep the legacy columns synchronized for old inserts and conservative reads.
- Report every violated leaf in `failed_conditions`, but count `blocking_alerts` only from violated leaves in branches contributing to a true expression.

## Alternatives considered

- **Keep one operator per Gate**: Simple and backwards-compatible, but cannot express mixed `AND`/`OR` policies.
- **Allow groups only one level deep**: Covers common `AND`-within-`OR` cases but cannot express arbitrary nesting such as `A AND (B OR C)`.
- **Add arbitrary predicates or a general policy language**: More powerful than required and would expand validation, documentation, and security-sensitive interpretation.

## Consequences

- The editor must show each group's operator and preserve parentheses when displaying nested rules.
- Existing flat Gates retain their current verdicts and remain editable through legacy clients.
- Older clients can display a conservative flattened projection of a nested Gate, which may over-block; they must use `expression` to display and edit the exact policy.
- All scan evaluation and live Gate views use the persisted expression, while the existing typed condition set remains unchanged.

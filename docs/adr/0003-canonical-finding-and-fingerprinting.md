# ADR 0003: Canonical Finding Model, Stable Fingerprinting & Fail-Closed Policy

- **Status**: Accepted
- **Date**: 2026-12-17

## Context

Combining multiple scanners creates inconsistent severity scales, fragile line-number baselines, duplicated suppression syntaxes (`nosemgrep`, `gitleaks:allow`), and dangerous silent partial failures in CI.

## Decision

1. Normalize all findings into a single canonical schema with 5 ordered severities (`info < low < medium < high < critical`).
2. Compute deterministic SHA-256 fingerprints from `(pillar, rule_id, normalized_file_path, whitespace_normalized_context)` so baselines survive line-number shifts and OS path differences.
3. Provide unified inline suppressions (`ephor:ignore[rule-id] reason="..." expires="YYYY-MM-DD"`) evaluated centrally by `ephor-core`, with opt-in legacy ignore compatibility.
4. Enforce strict CI exit codes (`0` clean, `1` blocking findings, `2` errors) with **fail-closed** behavior whenever an active engine fails unless `--allow-partial` is explicitly set.

## Consequences

- Governance (baselines, waivers, policies) works uniformly across all 3 pillars and external SARIF plugins.
- Migrating from an external adapter to a native engine preserves baseline continuity when rule IDs remain aligned.
- CI pipelines cannot accidentally turn green if a scanner crashes or a binary is missing.

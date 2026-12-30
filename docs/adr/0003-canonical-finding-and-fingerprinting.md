# ADR 0003: Canonical Finding Model, Stable Fingerprinting & Fail-Closed Policy

- **Status**: Accepted
- **Date**: 2026-12-17
- **Updated**: 2026-12-30

## Context

Combining multiple scanners creates inconsistent severity scales, fragile line-number baselines, duplicated suppression syntaxes (`nosemgrep`, `gitleaks:allow`), and silent partial failures in CI.

## Decision

1. Normalize all **Finding**s into a single canonical schema with 5 ordered severities (`info < low < medium < high < critical`) across SAST, SCA, Secrets, and external SARIF plugins.
2. Compute deterministic SHA-256 `Fingerprint`s from `(pillar, rule_id, normalized_file_path, whitespace_normalized_context)` — excluding `engine` — so baselines and server **Alert** history survive line-number shifts, OS path differences, and engine migrations.
3. Evaluate unified inline suppressions (`ephor:ignore[rule-id] reason="..." expires="YYYY-MM-DD"`) centrally in `ephor-core`, with opt-in legacy ignore compatibility (`nosemgrep`, `gitleaks:allow`).
4. Enforce strict CI exit codes (`0` clean, `1` blocking findings at or above `--fail-on`, `2` configuration/runtime/engine error) with **fail-closed** behavior whenever an active engine fails unless `--allow-partial` is explicitly set.

## Consequences

- Governance (baselines, waivers, Security Gates) works uniformly across all three pillars and external SARIF plugins.
- Migrating from an external adapter to a native engine preserves baseline and alert continuity when rule IDs remain aligned.
- CI pipelines cannot turn green silently if a scanner crashes or a required binary is missing.

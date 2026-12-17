# Contributing to ephor

Contributions are welcome under the Apache 2.0 license. You do not need to know Rust to make high-impact contributions.

## Ways to Contribute

1. **Curated SAST & Secret rules (no Rust required)**: see [docs/writing-rules.md](./docs/writing-rules.md). Every rule must include both true-positive (`ruleid:`) and false-positive (`ok:`) test fixtures.
2. **External SARIF plugins & CI templates**: test and share configurations for additional scanners.
3. **Rust core, adapters, and reporters**: see [docs/writing-adapters.md](./docs/writing-adapters.md) and [docs/architecture.md](./docs/architecture.md).
4. **False-positive reports**: open an issue with a minimal reproducible snippet using the False Positive template.

## Local Development (Rust 1.80+)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Architectural Rules

- `ephor-core` must stay **synchronous**, **offline**, and free of CLI or engine-specific dependencies.
- All code and rules are licensed under **Apache 2.0**; never submit proprietary or restricted rulesets.
- Never log or serialize raw secret values in findings, logs, or test outputs.
- Significant architectural changes require an ADR in [docs/adr/](./docs/adr/).

## Pull Request Checklist

- [ ] Formatting (`cargo fmt`) and lints (`cargo clippy`) pass with zero warnings.
- [ ] New behavior is covered by focused unit or integration tests.
- [ ] Rule changes include both TP and FP fixtures.
- [ ] Documentation or ADRs are updated when public contracts change.

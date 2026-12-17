# ADR 0004: Trunk Based Development, Conventional Commits, SemVer & Semantic Release

- **Status**: Accepted
- **Date**: 2026-12-17

## Context

`ephor` is an open-source CLI and library workspace targeting external contributors and automated CI consumers. Predictable versioning, clean commit history, minimal merge drift, and zero-friction automated releases are essential.

## Decision

1. **Trunk Based Development**: `main` is the single long-lived branch and must remain releasable at all times. Changes land via short-lived feature/fix branches (`feat/...`, `fix/...`, `chore/...`) merged cleanly into `main` via pull requests (squash merge). No long-lived `develop` or `release/*` branches.
2. **Conventional Commits 1.0.0**: All commits on `main` and pull request titles strictly follow `<type>[optional scope][!]: <description>` (`feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `build`, `perf`), enforced automatically in CI.
3. **SemVer 2.0.0**: Public CLI contracts, config schemas, SARIF output, and library APIs follow Semantic Versioning (`MAJOR.MINOR.PATCH`). Breaking changes are signaled via `!` or `BREAKING CHANGE:` footers.
4. **Semantic Release via `release-plz` (Bare SemVer Tags & Release Names)**: Automated SemVer calculation, `CHANGELOG.md` updates, Cargo workspace version bumping, Git tagging (`X.Y.Z`, e.g. `0.1.0` — strictly **without** a `v` prefix), and GitHub Releases (titled `X.Y.Z`, e.g. `0.1.0`) are driven natively in Rust by `release-plz` (zero Node.js dependency). Published SemVer tags (`[0-9]*.[0-9]*.[0-9]*`) trigger multi-OS binary and OCI container release builds.
5. **Standardized Pull Request Format & Mandatory Self-Review**: Every PR follows the canonical template in `.github/PULL_REQUEST_TEMPLATE.md` — a Conventional Commit title (≤ 72 chars) plus four structured sections: **Context & Motivation** (with issue link `Closes #N` / `Refs #N`), **Changes** (behavioral bullets), **Verification** (exact checks run), and **Risk & Compatibility** (explicitly declaring breaking changes and offline-first/security impact). Before merging any PR, contributors/agents must run `/mattpocock-skills:code-review` as a mandatory self-review gate.

## Consequences

- Every PR title directly drives SemVer bumps and changelog entries without manual version editing.
- Contributors have a single clear branching model and fast CI feedback on commit conventions.
- Release automation remains 100% within the Rust ecosystem (`release-plz` + `cargo-semver-checks`).

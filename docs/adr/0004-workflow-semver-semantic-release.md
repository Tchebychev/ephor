# ADR 0004: Trunk Based Development, Conventional Commits, SemVer & Semantic Release

- **Status**: Accepted
- **Date**: 2026-12-17
- **Updated**: 2026-12-30

## Context

`ephor` is an open-source workspace targeting external contributors and automated CI consumers. Predictable versioning, clean commit history, minimal merge drift, and zero-friction automated releases are essential.

## Decision

1. **Trunk Based Development**: `main` is the single long-lived branch and must remain releasable at all times. Changes land via short-lived branches (`feat/...`, `fix/...`, `docs/...`, `refactor/...`, `test/...`, `chore/...`) merged into `main` via pull requests (squash merge). No long-lived `develop` or `release/*` branches.
2. **Conventional Commits 1.0.0**: All commits on `main` and pull request titles follow `<type>[optional scope][!]: <description>` (`feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `build`, `perf`), enforced automatically in CI.
3. **SemVer 2.0.0**: Public CLI contracts, config schemas, SARIF output, server APIs, and library APIs follow Semantic Versioning (`MAJOR.MINOR.PATCH`). Breaking changes are signaled via `!` or `BREAKING CHANGE:` footers.
4. **Semantic Release via `release-plz` (Bare SemVer Tags)**: Automated SemVer calculation, unified `CHANGELOG.md` updates, Cargo workspace version bumping, bare Git tags (`X.Y.Z` without a `v` prefix), and GitHub Releases (`X.Y.Z`) are driven natively in Rust by `release-plz` (zero Node.js dependency). Published tags trigger multi-OS binary, OCI container, and Helm chart release builds.
5. **Standardized Pull Request Format**: Every PR follows `.github/PULL_REQUEST_TEMPLATE.md` — a Conventional Commit title (≤ 72 chars) plus **Context & Motivation**, **Changes**, **Verification**, and **Risk & Compatibility**.

## Consequences

- PR titles directly drive SemVer bumps and changelog entries without manual version editing.
- Contributors have one clear branching model and automated CI checks on commit conventions.
- Release automation stays entirely within the Rust ecosystem (`release-plz` with `semver_check = true`).

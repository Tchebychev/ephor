# Contributing to ephor

Contributions are welcome under the Apache 2.0 license. You do not need to know Rust to make high-impact contributions.

## Ways to Contribute

1. **Curated SAST & Secret rules (no Rust required)**: see [docs/writing-rules.md](./docs/writing-rules.md). Every rule must include both true-positive (`ruleid:`) and false-positive (`ok:`) test fixtures.
2. **External SARIF plugins & CI templates**: test and share configurations for additional scanners.
3. **Rust core, adapters, and reporters**: see [docs/writing-adapters.md](./docs/writing-adapters.md) and [docs/architecture.md](./docs/architecture.md).
4. **False-positive reports**: open an issue with a minimal reproducible snippet using the False Positive template.
5. **Terraform provider**: see [terraform-provider/README.md](./terraform-provider/README.md) for Go setup and provider tests.

## Local Development (Rust 1.94+)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Local Development (Terraform Provider, Go 1.25+)

```bash
cd terraform-provider
go fmt ./...
go build ./...
go vet ./...
go test ./...
```

Provider unit tests use a local mock Ephor API and do not require Terraform CLI, credentials, or network access to SCM/IdP services.

## Architectural Rules

- `ephor-core` must stay **synchronous**, **offline**, and free of CLI or engine-specific dependencies.
- All code and rules are licensed under **Apache 2.0**; never submit proprietary or restricted rulesets.
- Never log or serialize raw secret values in findings, logs, or test outputs.
- Significant architectural changes require an ADR in [docs/adr/](./docs/adr/).

## Git Workflow, Versioning & Releases

`ephor` strictly follows these engineering standards (see [ADR 0004](./docs/adr/0004-workflow-semver-semantic-release.md)):

- **Trunk Based Development**: `main` is always releasable. Work on short-lived branches (`feat/<slug>`, `fix/<slug>`, `chore/<slug>`) merged via small PRs (squash merge). No long-lived `develop` or `release` branches.
- **Conventional Commits**: Every commit on `main` and PR title must follow `<type>[optional scope][!]: <description>` (`feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `build`, `perf`), enforced automatically in CI.
- **SemVer 2.0.0**: Versions follow `MAJOR.MINOR.PATCH` (`feat:` -> minor, `fix:` -> patch, `!` / `BREAKING CHANGE:` -> major).
- **Semantic Release (`release-plz`)**: Version bumps, `CHANGELOG.md`, bare SemVer Git tags (`0.1.0`, never `v0.1.0`), and GitHub Releases (named `0.1.0`) are automated from Conventional Commits on `main`. Never bump versions or tag releases manually.
- **Standardized PR Format**: Follow [.github/PULL_REQUEST_TEMPLATE.md](./.github/PULL_REQUEST_TEMPLATE.md) on every PR: Conventional Commit title (≤ 72 chars), **Context & Motivation** (linking `Closes #N` / `Refs #N`), behavioral **Changes**, concrete **Verification**, and **Risk & Compatibility** (breaking changes + offline/security impact). Keep PRs focused on a single vertical slice.

## Pull Request Checklist

- [ ] PR title follows Conventional Commits (`feat:`, `fix:`, `chore:`, etc.).
- [ ] Formatting (`cargo fmt`) and lints (`cargo clippy`) pass with zero warnings.
- [ ] New behavior is covered by focused unit or integration tests.
- [ ] Rule changes include both TP and FP fixtures.
- [ ] Documentation or ADRs are updated when public contracts change.
